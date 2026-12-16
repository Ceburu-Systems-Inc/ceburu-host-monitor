package credtest

import (
	"bufio"
	"context"
	"database/sql"
	"database/sql/driver"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"os"
	"strings"
	"time"

	"github.com/go-sql-driver/mysql"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgproto3"
	"github.com/jackc/pgx/v5/stdlib"
	mssql "github.com/microsoft/go-mssqldb"
	"github.com/microsoft/go-mssqldb/msdsn"
	"go.mongodb.org/mongo-driver/v2/bson"
	"go.mongodb.org/mongo-driver/v2/mongo"
	"go.mongodb.org/mongo-driver/v2/mongo/options"
	"go.mongodb.org/mongo-driver/v2/mongo/readpref"
)

func databaseProbes(config Config) map[Kind]Probe {
	probes := map[Kind]Probe{MongoDB: ProbeFunc(func(ctx context.Context, r Request, c Credential) Outcome {
		return checkMongoDB(ctx, r, c, config.MaxResponseBytes)
	}), Redis: ProbeFunc(func(ctx context.Context, r Request, c Credential) Outcome {
		return checkRedis(ctx, r, c, config.MaxResponseBytes)
	})}
	for _, kind := range []Kind{PostgreSQL, MySQL, MSSQL} {
		probes[kind] = ProbeFunc(func(ctx context.Context, r Request, c Credential) Outcome {
			return checkSQLDatabase(ctx, r, c, config.MaxResponseBytes)
		})
	}
	return probes
}

func databaseCredentials(r Request, c Credential) bool {
	return c.Get("username") != "" && c.Get("password") != "" && (r.Options.AuthMethod == "" || r.Options.AuthMethod == "password") && !strings.Contains(r.Target, "://")
}

func sqlConnector(r Request, c Credential, limit int64) (driver.Connector, error) {
	secure, err := tlsConfig(r, c)
	if err != nil {
		return nil, err
	}
	user, password := c.Get("username"), c.Get("password")
	switch r.Kind {
	case PostgreSQL:
		// pgx has no parser option disabling environment-based service lookup.
		// Refuse it rather than read an ambient service file or change process state.
		if os.Getenv("PGSERVICE") != "" {
			return nil, errors.New("ambient PostgreSQL service configuration is not supported")
		}
		// An empty passfile path suppresses pgx's unconditional passfile read.
		// Explicit placeholders and settings prevent environment credential fallback.
		cfg, err := pgx.ParseConfig("host=127.0.0.1 port=5432 user=explicit password=explicit dbname=postgres sslmode=disable passfile='' target_session_attrs=any connect_timeout=0 channel_binding=prefer require_auth=password,md5,scram-sha-256 min_protocol_version=3.0 max_protocol_version=3.0 sslnegotiation=postgres")
		if err != nil {
			return nil, err
		}
		cfg.Host = r.Target
		cfg.Port = uint16(r.Port)
		if cfg.Port == 0 {
			cfg.Port = 5432
		}
		cfg.User = user
		cfg.Password = password
		cfg.Database = r.Options.Database
		if cfg.Database == "" {
			cfg.Database = "postgres"
		}
		cfg.TLSConfig = secure
		cfg.Fallbacks = nil
		cfg.RuntimeParams = map[string]string{"application_name": "ceburu-credential-test"}
		cfg.ConnectTimeout = 0
		cfg.KerberosSrvName = ""
		cfg.KerberosSpn = ""
		cfg.ValidateConnect = nil
		cfg.AfterConnect = nil
		cfg.RequireAuth = "password,md5,scram-sha-256"
		cfg.ChannelBinding = "prefer"
		cfg.MinProtocolVersion = "3.0"
		cfg.MaxProtocolVersion = "3.0"
		cfg.SSLNegotiation = "postgres"
		cfg.OAuthTokenProvider = nil
		cfg.DefaultQueryExecMode = pgx.QueryExecModeSimpleProtocol
		cfg.DialFunc = databaseDialer{limit}.DialContext
		cfg.BuildFrontend = func(reader io.Reader, writer io.Writer) *pgproto3.Frontend {
			front := pgproto3.NewFrontend(reader, writer)
			front.SetMaxBodyLen(int(max(limit, 1024)))
			return front
		}
		return stdlib.GetConnector(*cfg), nil
	case MySQL:
		cfg := mysql.NewConfig()
		cfg.User = user
		cfg.Passwd = password
		cfg.Net = "tcp"
		cfg.Addr = address(r, 3306)
		cfg.DBName = r.Options.Database
		cfg.TLS = secure
		cfg.AllowFallbackToPlaintext = false
		cfg.CheckConnLiveness = false
		cfg.MaxAllowedPacket = 1 << 20
		cfg.Logger = log.New(io.Discard, "", 0)
		cfg.DialFunc = databaseDialer{limit}.DialContext
		return mysql.NewConnector(cfg)
	case MSSQL:
		port := r.Port
		if port == 0 {
			port = 1433
		}
		db := r.Options.Database
		if db == "" {
			db = "master"
		}
		encryption := msdsn.Encryption(msdsn.EncryptionRequired)
		if secure == nil {
			encryption = msdsn.EncryptionDisabled
		}
		cfg := msdsn.Config{Host: r.Target, Port: uint64(port), User: user, Password: password, Database: db, TLSConfig: secure, Encryption: encryption, DisableRetry: true, Protocols: []string{"tcp"}, PacketSize: 4096, AppName: "ceburu-credential-test", HostInCertificateProvided: true}
		conn := mssql.NewConnectorConfig(cfg)
		conn.Dialer = databaseDialer{limit}
		return conn, nil
	}
	return nil, errors.New("unsupported database")
}

func checkSQLDatabase(ctx context.Context, r Request, c Credential, limit int64) Outcome {
	if !databaseCredentials(r, c) {
		return failure(Configuration, "invalid_configuration")
	}
	connector, err := sqlConnector(r, c, limit)
	if err != nil {
		return failure(Configuration, "invalid_configuration")
	}
	db := sql.OpenDB(connector)
	defer db.Close()
	db.SetMaxOpenConns(1)
	db.SetMaxIdleConns(0)
	// A pinned Conn avoids database/sql retrying a rejected/broken authentication.
	conn, err := db.Conn(ctx)
	if err != nil {
		return databaseFailure(err, true)
	}
	defer conn.Close()
	if err = conn.PingContext(ctx); err != nil {
		return databaseFailure(err, true)
	}
	query := "SELECT 1"
	if r.Kind == MySQL {
		query = "SELECT 1, CURRENT_USER()"
	}
	var one int
	if r.Kind == MySQL {
		var identity string
		err = conn.QueryRowContext(ctx, query).Scan(&one, &identity)
		if err == nil && strings.SplitN(identity, "@", 2)[0] != c.Get("username") {
			return failure(Authentication, "public_endpoint")
		}
	} else {
		err = conn.QueryRowContext(ctx, query).Scan(&one)
	}
	if err != nil {
		return databaseFailure(err, false)
	}
	if one != 1 {
		out := failure(Authorization, "protocol_error")
		out.Authentication = Passed
		return out
	}
	out := authorized()
	out.Message = "Credentials accepted and SELECT 1 succeeded; monitoring catalog and performance-view permissions were not checked."
	out.Checks = []Check{{Name: "select_one", Stage: Authorization, State: Passed, Code: "read_access", Message: out.Message}}
	return out
}

func databaseFailure(err error, login bool) Outcome {
	if errors.Is(err, errDatabaseLimit) {
		return failure(Connectivity, "response_limit")
	}
	var pg *pgconn.PgError
	var my *mysql.MySQLError
	var ms mssql.Error
	auth, denied := false, false
	if errors.As(err, &pg) {
		auth = pg.Code == "28P01"
		denied = pg.Code == "42501" || pg.Code == "28000"
	}
	if errors.As(err, &my) {
		auth = my.Number == 1045 || my.Number == 1698
		denied = my.Number == 1044 || my.Number == 1142 || my.Number == 1143 || my.Number == 1227
	}
	if errors.As(err, &ms) {
		auth = ms.Number == 18456
		denied = ms.Number == 229 || ms.Number == 230 || ms.Number == 916 || ms.Number == 4060
	}
	if auth {
		return failure(Authentication, "authentication_failed")
	}
	if denied {
		if login {
			return failure(Authentication, "forbidden")
		}
		return failure(Authorization, "permission_denied")
	}
	out := networkFailure(err)
	if !login {
		out.Authentication = Passed
		out.Authorization = Unknown
	}
	return out
}

func checkMongoDB(ctx context.Context, r Request, c Credential, limit int64) Outcome {
	if !databaseCredentials(r, c) {
		return failure(Configuration, "invalid_configuration")
	}
	secure, err := tlsConfig(r, c)
	if err != nil {
		return failure(Configuration, "invalid_configuration")
	}
	source := r.Options.AuthSource
	if source == "" {
		source = "admin"
	}
	opts := options.Client().SetHosts([]string{address(r, 27017)}).SetDirect(true).
		SetAuth(options.Credential{Username: c.Get("username"), Password: c.Get("password"), PasswordSet: true, AuthSource: source}).
		SetTLSConfig(secure).SetRetryReads(false).SetRetryWrites(false).SetMaxPoolSize(1).SetMinPoolSize(0).SetMaxConnecting(1).SetDialer(databaseDialer{limit})
	client, err := mongo.Connect(opts)
	if err != nil {
		return failure(Configuration, "invalid_configuration")
	}
	defer func() {
		cleanup, cancel := context.WithTimeout(context.Background(), time.Second)
		defer cancel()
		_ = client.Disconnect(cleanup)
	}()
	if err = client.Ping(ctx, readpref.Primary()); err != nil {
		return mongoFailure(err, true)
	}
	// connectionStatus confirms the supplied user authenticated even on servers
	// whose ping operation is public.
	var status struct {
		AuthInfo struct {
			Users []struct {
				User string `bson:"user"`
				DB   string `bson:"db"`
			} `bson:"authenticatedUsers"`
		} `bson:"authInfo"`
	}
	err = client.Database(source).RunCommand(ctx, bson.D{{Key: "connectionStatus", Value: 1}, {Key: "showPrivileges", Value: false}}).Decode(&status)
	if err != nil {
		return mongoFailure(err, false)
	}
	found := false
	for _, user := range status.AuthInfo.Users {
		if user.User == c.Get("username") && user.DB == source {
			found = true
		}
	}
	if !found {
		return failure(Authentication, "public_endpoint")
	}
	if r.Options.Database == "" {
		out := authenticated()
		out.Message = "MongoDB credentials accepted; a database is required to check dbStats permission."
		return out
	}
	var stats bson.Raw
	err = client.Database(r.Options.Database).RunCommand(ctx, bson.D{{Key: "dbStats", Value: 1}, {Key: "scale", Value: 1}}).Decode(&stats)
	if err != nil {
		return mongoFailure(err, false)
	}
	out := authorized()
	out.Message = "Credentials accepted and dbStats succeeded for the selected database; collection and server-monitoring permissions were not checked."
	out.Checks = []Check{{Name: "database_stats", Stage: Authorization, State: Passed, Code: "read_access", Message: out.Message}}
	return out
}

func mongoFailure(err error, login bool) Outcome {
	if errors.Is(err, errDatabaseLimit) {
		return failure(Connectivity, "response_limit")
	}
	var command mongo.CommandError
	if errors.As(err, &command) {
		if command.Code == 18 {
			return failure(Authentication, "authentication_failed")
		}
		if command.Code == 13 {
			if login {
				return failure(Authentication, "forbidden")
			}
			return failure(Authorization, "permission_denied")
		}
	}
	// Authentication handshake errors wrap server errors in the driver's public
	// ServerError interface, rather than consistently exposing CommandError.
	var server mongo.ServerError
	if errors.As(err, &server) && server.HasErrorCode(18) {
		return failure(Authentication, "authentication_failed")
	}
	out := networkFailure(err)
	if !login {
		out.Authentication = Passed
	}
	return out
}

// Only the two bounded simple replies needed by AUTH and PING are accepted.
func redisReply(reader *bufio.Reader) (string, bool, error) {
	line, err := reader.ReadString('\n')
	if err != nil {
		return "", false, err
	}
	if len(line) > 4096 {
		return "", false, errors.New("reply limit")
	}
	if !strings.HasSuffix(line, "\r\n") || len(line) < 3 || (line[0] != '+' && line[0] != '-') {
		return "", false, errors.New("invalid reply")
	}
	return line[1 : len(line)-2], line[0] == '-', nil
}

func redisCommand(writer io.Writer, args ...string) error {
	if _, err := fmt.Fprintf(writer, "*%d\r\n", len(args)); err != nil {
		return err
	}
	for _, arg := range args {
		if _, err := fmt.Fprintf(writer, "$%d\r\n%s\r\n", len(arg), arg); err != nil {
			return err
		}
	}
	return nil
}

func checkRedis(ctx context.Context, r Request, c Credential, limit int64) Outcome {
	if c.Get("password") == "" || (r.Options.AuthMethod != "" && r.Options.AuthMethod != "password") || strings.Contains(r.Target, "://") {
		return failure(Configuration, "invalid_configuration")
	}
	if limit < 1024 {
		limit = 1024
	}
	conn, err := dialTCP(ctx, r, c, 6379, true)
	if err != nil {
		return networkFailure(err)
	}
	defer conn.Close()
	stop := bindContext(ctx, conn)
	defer stop()
	reader := bufio.NewReaderSize(io.LimitReader(conn, min(limit, 8192)), 4096)
	if err = redisCommand(conn, "PING"); err != nil {
		return networkFailure(err)
	}
	initial, rejected, err := redisReply(reader)
	if err != nil {
		return networkFailure(err)
	}
	if !rejected {
		return failure(Authentication, "public_endpoint")
	}
	if !strings.HasPrefix(initial, "NOAUTH ") {
		return failure(Authentication, "forbidden")
	}
	args := []string{"AUTH"}
	if c.Get("username") != "" {
		args = append(args, c.Get("username"))
	}
	args = append(args, c.Get("password"))
	if err = redisCommand(conn, args...); err != nil {
		return networkFailure(err)
	}
	reply, rejected, err := redisReply(reader)
	if err != nil {
		return networkFailure(err)
	}
	if rejected {
		if strings.HasPrefix(reply, "WRONGPASS ") || reply == "ERR invalid password" {
			return failure(Authentication, "authentication_failed")
		}
		if strings.HasPrefix(reply, "ERR AUTH ") && (strings.Contains(reply, "without any password") || strings.Contains(reply, "no password is set")) {
			return failure(Authentication, "public_endpoint")
		}
		return failure(Authentication, "forbidden")
	}
	if reply != "OK" {
		return failure(Authentication, "protocol_error")
	}
	if err = redisCommand(conn, "PING"); err != nil {
		out := networkFailure(err)
		out.Authentication = Passed
		return out
	}
	reply, rejected, err = redisReply(reader)
	if err != nil {
		out := networkFailure(err)
		out.Authentication = Passed
		return out
	}
	if rejected {
		if strings.HasPrefix(reply, "NOPERM ") {
			return failure(Authorization, "permission_denied")
		}
		return failure(Authorization, "protocol_error")
	}
	if reply != "PONG" {
		return failure(Authorization, "protocol_error")
	}
	out := authorized()
	out.Message = "Credentials accepted and PING succeeded; INFO and other monitoring permissions were not checked."
	out.Checks = []Check{{Name: "ping", Stage: Authorization, State: Passed, Code: "read_access", Message: out.Message}}
	return out
}

var errDatabaseLimit = errors.New("database response limit")

// Limit wire bytes per connection, including TLS negotiation overhead.
type databaseDialer struct{ limit int64 }

func (d databaseDialer) DialContext(ctx context.Context, network, addr string) (net.Conn, error) {
	conn, err := (&net.Dialer{}).DialContext(ctx, network, addr)
	if err != nil {
		return nil, err
	}
	limit := d.limit
	if limit < 1024 {
		limit = 1024
	}
	return &databaseLimitedConn{Conn: conn, remaining: limit}, nil
}

type databaseLimitedConn struct {
	net.Conn
	remaining int64
}

func (c *databaseLimitedConn) Read(b []byte) (int, error) {
	if c.remaining <= 0 {
		return 0, errDatabaseLimit
	}
	if int64(len(b)) > c.remaining {
		b = b[:c.remaining]
	}
	n, err := c.Conn.Read(b)
	c.remaining -= int64(n)
	return n, err
}
