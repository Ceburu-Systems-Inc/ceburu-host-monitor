package credtest

import (
	"bufio"
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/go-sql-driver/mysql"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgproto3"
	mssql "github.com/microsoft/go-mssqldb"
)

func TestDatabaseErrorsDoNotConfuseTransportWithBadPasswords(t *testing.T) {
	for _, tt := range []struct {
		name  string
		err   error
		login bool
		auth  State
		code  string
	}{
		{"postgres password", &pgconn.PgError{Code: "28P01"}, true, Failed, "authentication_failed"},
		{"postgres host policy", &pgconn.PgError{Code: "28000"}, true, Unknown, "forbidden"},
		{"postgres permission", &pgconn.PgError{Code: "42501"}, false, Passed, "permission_denied"},
		{"mysql password", &mysql.MySQLError{Number: 1045}, true, Failed, "authentication_failed"},
		{"mysql database permission", &mysql.MySQLError{Number: 1044}, true, Unknown, "forbidden"},
		{"mssql password", mssql.Error{Number: 18456}, true, Failed, "authentication_failed"},
		{"mssql permission", mssql.Error{Number: 229}, false, Passed, "permission_denied"},
		{"timeout", context.DeadlineExceeded, true, Unknown, "timeout"},
		{"unknown", errors.New("password=must-never-leak"), true, Unknown, "connection_failed"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			got := databaseFailure(tt.err, tt.login)
			if got.Authentication != tt.auth || got.Code != tt.code {
				t.Fatalf("got %+v", got)
			}
		})
	}
}

func databaseFixture(t *testing.T, serve func(net.Conn)) Request {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		conn, err := listener.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		_ = conn.SetDeadline(time.Now().Add(3 * time.Second))
		serve(conn)
	}()
	t.Cleanup(func() {
		_ = listener.Close()
		select {
		case <-done:
		case <-time.After(4 * time.Second):
			t.Error("database fixture did not stop")
		}
	})
	host, port, _ := net.SplitHostPort(listener.Addr().String())
	number, _ := strconv.Atoi(port)
	return Request{Target: host, Port: number, Options: Options{TLSMode: "disable", AllowInsecure: true}}
}

func TestRedisAuthAndPermissionProtocol(t *testing.T) {
	for _, tt := range []struct {
		name, auth, ping, code string
		authentication         State
	}{
		{"accepted", "+OK\r\n", "+PONG\r\n", "read_access", Passed},
		{"wrong password", "-WRONGPASS invalid credentials\r\n", "", "authentication_failed", Failed},
		{"no auth configured", "-ERR AUTH <password> called without any password configured for the default user\r\n", "", "public_endpoint", Unknown},
		{"ping denied", "+OK\r\n", "-NOPERM this user has no permissions to run ping\r\n", "permission_denied", Passed},
	} {
		t.Run(tt.name, func(t *testing.T) {
			r := databaseFixture(t, func(conn net.Conn) {
				reader := bufio.NewReader(conn)
				for i := 0; i < 3; i++ {
					if _, err := reader.ReadString('\n'); err != nil {
						return
					}
				}
				_, _ = io.WriteString(conn, "-NOAUTH Authentication required\r\n")
				for i := 0; i < 7; i++ {
					if _, err := reader.ReadString('\n'); err != nil {
						return
					}
				}
				_, _ = io.WriteString(conn, tt.auth)
				if tt.ping != "" {
					for i := 0; i < 3; i++ {
						if _, err := reader.ReadString('\n'); err != nil {
							return
						}
					}
					_, _ = io.WriteString(conn, tt.ping)
				}
			})
			ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
			defer cancel()
			out := checkRedis(ctx, r, NewCredential(map[string]string{"username": "monitor", "password": "test-password"}), 4096)
			if out.Code != tt.code || out.Authentication != tt.authentication {
				t.Fatalf("got %+v", out)
			}
		})
	}
}

func TestPostgreSQLRealDriverChallengeAndRead(t *testing.T) {
	for _, mode := range []string{"accepted", "password_rejected", "read_denied", "trust"} {
		t.Run(mode, func(t *testing.T) {
			r := databaseFixture(t, func(conn net.Conn) {
				backend := pgproto3.NewBackend(conn, conn)
				if _, err := backend.ReceiveStartupMessage(); err != nil {
					return
				}
				if mode != "trust" {
					backend.Send(&pgproto3.AuthenticationCleartextPassword{})
					if backend.Flush() != nil {
						return
					}
					msg, err := backend.Receive()
					if err != nil {
						return
					}
					password, ok := msg.(*pgproto3.PasswordMessage)
					if !ok || password.Password != "test-password" {
						return
					}
					if mode == "password_rejected" {
						backend.Send(&pgproto3.ErrorResponse{Severity: "FATAL", Code: "28P01", Message: "rejected-secret-never-print"})
						_ = backend.Flush()
						return
					}
				}
				backend.Send(&pgproto3.AuthenticationOk{})
				backend.Send(&pgproto3.ParameterStatus{Name: "standard_conforming_strings", Value: "on"})
				backend.Send(&pgproto3.ParameterStatus{Name: "client_encoding", Value: "UTF8"})
				backend.Send(&pgproto3.ParameterStatus{Name: "server_version", Value: "15.0"})
				backend.Send(&pgproto3.ReadyForQuery{TxStatus: 'I'})
				if backend.Flush() != nil {
					return
				}
				for {
					msg, err := backend.Receive()
					if err != nil {
						return
					}
					query, ok := msg.(*pgproto3.Query)
					if !ok {
						return
					}
					if strings.TrimSpace(query.String) == "-- ping" {
						backend.Send(&pgproto3.EmptyQueryResponse{})
					} else if mode == "read_denied" {
						backend.Send(&pgproto3.ErrorResponse{Severity: "ERROR", Code: "42501", Message: "permission denied"})
					} else {
						backend.Send(&pgproto3.RowDescription{Fields: []pgproto3.FieldDescription{{Name: []byte("one"), DataTypeOID: 23, DataTypeSize: 4, TypeModifier: -1}}})
						backend.Send(&pgproto3.DataRow{Values: [][]byte{[]byte("1")}})
						backend.Send(&pgproto3.CommandComplete{CommandTag: []byte("SELECT 1")})
					}
					backend.Send(&pgproto3.ReadyForQuery{TxStatus: 'I'})
					if backend.Flush() != nil {
						return
					}
				}
			})
			r.Kind = PostgreSQL
			ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
			defer cancel()
			out := checkSQLDatabase(ctx, r, NewCredential(map[string]string{"username": "monitor", "password": "test-password"}), 1<<20)
			want := map[string]string{"accepted": "read_access", "password_rejected": "authentication_failed", "read_denied": "permission_denied"}
			if mode == "trust" {
				if out.Authentication == Passed {
					t.Fatalf("trust authentication falsely passed: %+v", out)
				}
			} else if out.Code != want[mode] {
				t.Fatalf("got %+v", out)
			}
		})
	}
}

func TestRedisRejectsMalformedAndOversizedResponses(t *testing.T) {
	for _, value := range []string{"+OK\n", "$3\r\nfoo\r\n", "+" + strings.Repeat("x", 5000) + "\r\n"} {
		if _, _, err := redisReply(bufio.NewReader(strings.NewReader(value))); err == nil {
			t.Fatal("accepted invalid reply")
		}
	}
}

func TestMySQLRealDriverRejectsPassword(t *testing.T) {
	r := databaseFixture(t, func(conn net.Conn) {
		packet := func(sequence byte, payload []byte) {
			header := []byte{byte(len(payload)), byte(len(payload) >> 8), byte(len(payload) >> 16), sequence}
			_, _ = conn.Write(append(header, payload...))
		}
		// Protocol 10 challenge with native password authentication and protocol 4.1.
		greeting := []byte{10}
		greeting = append(greeting, []byte("5.7.0-test\x00")...)
		greeting = append(greeting, 1, 0, 0, 0)
		greeting = append(greeting, []byte("12345678")...)
		greeting = append(greeting, 0, 0x01, 0x82, 0x21, 0x02, 0, 0x08, 0, 21)
		greeting = append(greeting, make([]byte, 10)...)
		greeting = append(greeting, []byte("abcdefghijkl\x00mysql_native_password\x00")...)
		packet(0, greeting)
		header := make([]byte, 4)
		if _, err := io.ReadFull(conn, header); err != nil {
			return
		}
		length := int(header[0]) | int(header[1])<<8 | int(header[2])<<16
		if length > 4096 {
			return
		}
		if _, err := io.CopyN(io.Discard, conn, int64(length)); err != nil {
			return
		}
		payload := []byte{0xff, 0, 0, '#'}
		binary.LittleEndian.PutUint16(payload[1:3], 1045)
		payload = append(payload, []byte("28000credential-secret-never-print")...)
		packet(2, payload)
	})
	r.Kind = MySQL
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	out := checkSQLDatabase(ctx, r, NewCredential(map[string]string{"username": "monitor", "password": "test-password"}), 1<<20)
	if out.Code != "authentication_failed" || out.Authentication != Failed {
		t.Fatalf("got %+v", out)
	}
}

func TestRedisPublicAndCanceled(t *testing.T) {
	r := databaseFixture(t, func(conn net.Conn) {
		reader := bufio.NewReader(conn)
		for i := 0; i < 3; i++ {
			if _, err := reader.ReadString('\n'); err != nil {
				return
			}
		}
		_, _ = io.WriteString(conn, "+PONG\r\n")
	})
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	credentials := NewCredential(map[string]string{"password": "test-password"})
	if out := checkRedis(ctx, r, credentials, 4096); out.Code != "public_endpoint" || out.Authentication == Passed {
		t.Fatalf("got %+v", out)
	}
	canceled, stop := context.WithCancel(context.Background())
	stop()
	if out := checkRedis(canceled, r, credentials, 4096); out.Code != "canceled" {
		t.Fatalf("got %+v", out)
	}
}

func TestDatabaseRequiresExplicitCredentials(t *testing.T) {
	for kind, probe := range databaseProbes(DefaultConfig()) {
		t.Run(string(kind), func(t *testing.T) {
			got := probe.Check(context.Background(), Request{Kind: kind, Target: "127.0.0.1"}, NewCredential(nil))
			if got.Code != "invalid_configuration" {
				t.Fatalf("got %+v", got)
			}
		})
	}
}

func TestPostgreSQLConnectorUsesExplicitSettings(t *testing.T) {
	t.Setenv("PGSERVICE", "")
	t.Setenv("PGPASSFILE", "__ambient_credential_file_must_not_be_read__")
	t.Setenv("PGUSER", "ambient-user")
	t.Setenv("PGPASSWORD", "ambient-password")
	t.Setenv("PGHOST", "ambient.example.test")
	t.Setenv("PGCHANNELBINDING", "invalid-ambient-setting")
	request := Request{Kind: PostgreSQL, Target: "example.test", Options: Options{TLSMode: "disable", AllowInsecure: true}}
	credential := NewCredential(map[string]string{"username": "monitor", "password": "fixture-password"})
	if connector, err := sqlConnector(request, credential, 1<<20); err != nil || connector == nil {
		t.Fatalf("explicit connector failed: %v", err)
	}
	t.Setenv("PGSERVICE", "blocked-ambient-service")
	if _, err := sqlConnector(request, credential, 1<<20); err == nil {
		t.Fatal("ambient service lookup was allowed")
	}
}
