package credtest

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"html"
	"io"
	"log/slog"
	"maps"
	"net"
	"net/url"
	"os"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	hostmonitor "github.com/Ceburu-Systems-Inc/ceburu-host-monitor"
	"github.com/Ceburu-Systems-Inc/ceburu-host-monitor/internal/configdoc"
	"github.com/Ceburu-Systems-Inc/ceburu-host-monitor/transport"
)

type Checker struct {
	config      Config
	credentials Credentials
	probes      map[Kind]Probe
}

func New(config Config, credentials Credentials, probes map[Kind]Probe) (*Checker, error) {
	if config.Workers < 1 || config.Workers > 64 || config.MaxRequests < 1 || config.MaxRequests > 5000 || config.Timeout < time.Millisecond || config.Timeout > 2*time.Minute || config.MaxResponseBytes < 1024 || config.MaxResponseBytes > 16<<20 {
		return nil, errors.New("invalid credential checker limits")
	}
	if credentials == nil {
		return nil, errors.New("credential provider required")
	}
	copy := map[Kind]Probe{}
	for k, p := range probes {
		if p != nil {
			copy[k] = p
		}
	}
	return &Checker{config, credentials, copy}, nil
}

func (c *Checker) Supported() []Kind {
	out := make([]Kind, 0, len(c.probes))
	for k := range c.probes {
		out = append(out, k)
	}
	sort.Slice(out, func(i, j int) bool { return out[i] < out[j] })
	return out
}

func (c *Checker) Check(ctx context.Context, request Request) (result Result) {
	started := time.Now()
	result = Result{ID: request.ID, Kind: request.Kind}
	var credential Credential
	defer func() {
		if recover() != nil {
			result.Outcome = failure(Configuration, "probe_panic")
		}
		result.Outcome = sanitize(result.Outcome, credential)
		result.DurationMS = time.Since(started).Milliseconds()
		result.Status = outcomeStatus(result.Outcome)
	}()
	if ctx.Err() != nil {
		result.Outcome = failure(Connectivity, "canceled")
		return
	}
	if err := validateRequest(request); err != nil {
		result.Outcome = failure(Configuration, "invalid_configuration")
		return
	}
	result.Target = request.Target
	probe := c.probes[request.Kind]
	if probe == nil {
		result.Outcome = failure(Configuration, "unsupported_protocol")
		return
	}
	timeout := c.config.Timeout
	if request.TimeoutMS > 0 {
		timeout = min(timeout, time.Duration(request.TimeoutMS)*time.Millisecond)
	}
	child, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	var err error
	credential, err = c.credentials.Resolve(child, request.CredentialRef)
	if child.Err() != nil {
		result.Outcome = networkFailure(child.Err())
		return
	}
	if err != nil || !validCredential(credential) {
		result.Outcome = failure(Configuration, "credentials_unavailable")
		return
	}
	result.Outcome = probe.Check(child, request, credential)
	if child.Err() != nil {
		result.Outcome = networkFailure(child.Err())
	}
	return
}

func (c *Checker) CheckAll(ctx context.Context, requests []Request) ([]Result, error) {
	if len(requests) > c.config.MaxRequests {
		return nil, errors.New("credential batch exceeds request limit")
	}
	seen := map[string]bool{}
	for _, r := range requests {
		if r.ID != "" && seen[r.ID] {
			return nil, errors.New("credential batch contains duplicate IDs")
		}
		seen[r.ID] = true
	}
	results := make([]Result, len(requests))
	jobs := make(chan int)
	var wg sync.WaitGroup
	for i := 0; i < min(c.config.Workers, len(requests)); i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for index := range jobs {
				results[index] = c.Check(ctx, requests[index])
			}
		}()
	}
	for i := range requests {
		select {
		case jobs <- i:
		case <-ctx.Done():
			results[i] = Result{ID: requests[i].ID, Kind: requests[i].Kind, Status: "canceled", Outcome: failure(Connectivity, "canceled")}
		}
	}
	close(jobs)
	wg.Wait()
	return results, nil
}

func validateRequest(r Request) error {
	if r.ID == "" || len(r.ID) > 256 || r.CredentialRef == "" || len(r.CredentialRef) > 256 || len(r.Target) == 0 || len(r.Target) > 2048 || r.Port < 0 || r.Port > 65535 || r.TimeoutMS < 0 || r.TimeoutMS > 120000 {
		return errors.New("invalid request fields")
	}
	for _, s := range []string{r.ID, r.CredentialRef, r.Target, r.Options.ServerName, r.Options.Database, r.Options.AuthSource, r.Options.Domain, r.Options.BaseDN, r.Options.Path, r.Options.Header, r.Options.HeaderPrefix, r.Options.TokenURL, r.Options.ResourceURL, r.Options.Scope, r.Options.TenantID, r.Options.Region, r.Options.ProjectID, r.Options.SubscriptionID, r.Options.OrganizationID, r.Options.SiteID, r.Options.AuthMethod, r.Options.Capability, r.Options.SNMPVersion, r.Options.SecurityLevel, r.Options.AuthProtocol, r.Options.PrivacyProtocol, r.Options.ContextName} {
		if len(s) > 4096 || strings.ContainsAny(s, "\x00\r\n") {
			return errors.New("invalid connection option")
		}
	}
	if r.Options.TLSMode != "" && r.Options.TLSMode != "verify" && r.Options.TLSMode != "disable" && r.Options.TLSMode != "unverified" {
		return errors.New("invalid TLS mode")
	}
	if (r.Options.TLSMode == "disable" || r.Options.TLSMode == "unverified") && !r.Options.AllowInsecure {
		return errors.New("unencrypted or unverified transport needs explicit opt-in")
	}
	if strings.Contains(r.Target, "://") {
		u, e := url.Parse(r.Target)
		if e != nil || u.Hostname() == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" || (u.Scheme != "http" && u.Scheme != "https") {
			return errors.New("invalid endpoint URL")
		}
		if u.Scheme == "http" && !r.Options.AllowInsecure {
			return errors.New("HTTP requires explicit opt-in")
		}
	} else if strings.ContainsAny(r.Target, " /\\@?#") {
		return errors.New("target must be a host or endpoint URL")
	} else if strings.Contains(r.Target, ":") && net.ParseIP(r.Target) == nil {
		return errors.New("specify port separately")
	}
	return nil
}

func validCredential(c Credential) bool {
	if len(c.fields) == 0 || len(c.fields) > 32 {
		return false
	}
	size := 0
	for k, v := range c.fields {
		if len(k) > 128 || len(v) > 512<<10 {
			return false
		}
		size += len(k) + len(v)
	}
	return size <= 1<<20
}

type EnvCredentials struct{}

var referencePattern = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]{0,127}$`)
var credentialFields = []string{"username", "password", "private_key", "private_key_passphrase", "known_hosts_file", "tls_ca_file", "tls_cert_file", "tls_key_file", "token", "api_key", "client_id", "client_secret", "access_key_id", "secret_access_key", "session_token", "service_account_json", "snmp_community", "snmp_auth_password", "snmp_privacy_password"}

func (EnvCredentials) Resolve(ctx context.Context, ref string) (Credential, error) {
	if err := ctx.Err(); err != nil {
		return Credential{}, err
	}
	if !referencePattern.MatchString(ref) {
		return Credential{}, errors.New("invalid credential reference")
	}
	fields := map[string]string{}
	for _, key := range credentialFields {
		if value, ok := os.LookupEnv(ref + "_" + strings.ToUpper(key)); ok {
			fields[key] = value
		}
	}
	if len(fields) == 0 {
		return Credential{}, errors.New("credential not configured")
	}
	return NewCredential(fields), nil
}

type Kind string

const (
	SSH        Kind = "ssh"
	WinRM      Kind = "winrm"
	WMI        Kind = "wmi"
	SMB        Kind = "smb"
	SNMP       Kind = "snmp"
	LDAP       Kind = "ldap"
	VSphere    Kind = "vsphere"
	ESXi       Kind = "esxi"
	VCenter    Kind = "vcenter"
	HTTP       Kind = "http"
	OAuth2     Kind = "oauth2"
	PostgreSQL Kind = "postgresql"
	MySQL      Kind = "mysql"
	MSSQL      Kind = "mssql"
	MongoDB    Kind = "mongodb"
	Redis      Kind = "redis"
	AWS        Kind = "aws"
	Azure      Kind = "azure"
	GCP        Kind = "gcp"
	Kubernetes Kind = "kubernetes"
)

type State string

const (
	Passed  State = "passed"
	Failed  State = "failed"
	Unknown State = "unknown"
	Skipped State = "skipped"
)

type Stage string

const (
	Configuration  Stage = "configuration"
	Connectivity   Stage = "connectivity"
	Trust          Stage = "trust"
	Authentication Stage = "authentication"
	Authorization  Stage = "authorization"
)

// Options contains nonsecret connection/check parameters. Credential material
// belongs exclusively in Credentials; no raw DSN or arbitrary command is accepted.
type Options struct {
	TLSMode         string `json:"tls_mode,omitempty"` // verify (default), or disable/unverified with AllowInsecure
	AllowInsecure   bool   `json:"allow_insecure,omitempty"`
	ServerName      string `json:"server_name,omitempty"`
	AuthMethod      string `json:"auth_method,omitempty"`
	Database        string `json:"database,omitempty"`
	AuthSource      string `json:"auth_source,omitempty"`
	Domain          string `json:"domain,omitempty"`
	BaseDN          string `json:"base_dn,omitempty"`
	Path            string `json:"path,omitempty"`
	Header          string `json:"header,omitempty"`
	HeaderPrefix    string `json:"header_prefix,omitempty"`
	TokenURL        string `json:"token_url,omitempty"`
	ResourceURL     string `json:"resource_url,omitempty"`
	Scope           string `json:"scope,omitempty"`
	TenantID        string `json:"tenant_id,omitempty"`
	Region          string `json:"region,omitempty"`
	ProjectID       string `json:"project_id,omitempty"`
	SubscriptionID  string `json:"subscription_id,omitempty"`
	OrganizationID  string `json:"organization_id,omitempty"`
	SiteID          string `json:"site_id,omitempty"`
	SNMPVersion     string `json:"snmp_version,omitempty"`
	SecurityLevel   string `json:"security_level,omitempty"`
	AuthProtocol    string `json:"auth_protocol,omitempty"`
	PrivacyProtocol string `json:"privacy_protocol,omitempty"`
	ContextName     string `json:"context_name,omitempty"`
	Capability      string `json:"capability,omitempty"` // optional fixed read check, never a command
}

type Request struct {
	ID            string  `json:"id"`
	Kind          Kind    `json:"kind"`
	Target        string  `json:"target"`
	Port          int     `json:"port,omitempty"`
	CredentialRef string  `json:"credential_ref"`
	TimeoutMS     int     `json:"timeout_ms,omitempty"`
	Options       Options `json:"options,omitempty"`
}

// Credential cannot be serialized or formatted into logs. Field names are
// protocol-specific, e.g. username/password/token/private_key/tls_ca_file.
type Credential struct{ fields map[string]string }

func NewCredential(fields map[string]string) Credential {
	copy := make(map[string]string, len(fields))
	for k, v := range fields {
		copy[k] = v
	}
	return Credential{copy}
}
func (c Credential) Get(name string) string     { return c.fields[name] }
func (Credential) String() string               { return "[redacted credential]" }
func (Credential) GoString() string             { return "[redacted credential]" }
func (Credential) LogValue() slog.Value         { return slog.StringValue("[redacted credential]") }
func (Credential) MarshalJSON() ([]byte, error) { return []byte(`{}`), nil }

type Credentials interface {
	Resolve(context.Context, string) (Credential, error)
}
type CredentialsFunc func(context.Context, string) (Credential, error)

func (f CredentialsFunc) Resolve(ctx context.Context, ref string) (Credential, error) {
	return f(ctx, ref)
}

type Check struct {
	Name    string `json:"name"`
	Stage   Stage  `json:"stage"`
	State   State  `json:"state"`
	Code    string `json:"code"`
	Message string `json:"message"`
}

type Outcome struct {
	Authentication State             `json:"authentication"`
	Authorization  State             `json:"authorization"`
	Stage          Stage             `json:"stage"`
	Code           string            `json:"code"`
	Message        string            `json:"message"`
	Checks         []Check           `json:"checks,omitempty"`
	Details        map[string]string `json:"details,omitempty"` // protocol facts for diagnosis, never secrets
}

func (o Outcome) with(key, value string) Outcome {
	if value == "" {
		return o
	}
	details := maps.Clone(o.Details)
	if details == nil {
		details = map[string]string{}
	}
	details[key] = value
	o.Details = details
	return o
}

type Result struct {
	ID     string `json:"id"`
	Kind   Kind   `json:"kind"`
	Target string `json:"target,omitempty"`
	Status string `json:"status"` // success, failed, partial, inconclusive, canceled
	Outcome
	DurationMS int64 `json:"duration_ms"`
}

type Probe interface {
	Check(context.Context, Request, Credential) Outcome
}
type ProbeFunc func(context.Context, Request, Credential) Outcome

func (f ProbeFunc) Check(ctx context.Context, r Request, c Credential) Outcome { return f(ctx, r, c) }

type Config struct {
	Workers          int
	MaxRequests      int
	Timeout          time.Duration
	MaxResponseBytes int64
}

func DefaultConfig() Config {
	return Config{Workers: 8, MaxRequests: 1000, Timeout: 15 * time.Second, MaxResponseBytes: 1 << 20}
}

// Keep the result contract JSON-compatible without ever embedding a Credential.
var _ json.Marshaler = Credential{}

var messages = map[string]string{
	"authenticated":              "Credentials accepted; no additional permission check was requested.",
	"read_access":                "Credentials accepted and the requested read check succeeded.",
	"invalid_configuration":      "Check the target, protocol options and required fields.",
	"credentials_unavailable":    "Credential resolution failed or material exceeds limits.",
	"unsupported_protocol":       "No credential checker is registered for this protocol.",
	"unsupported_authentication": "This authentication method is not supported by this checker.",
	"authentication_failed":      "The service rejected authentication; check account policy and credential material.",
	"permission_denied":          "Authentication succeeded but the requested read operation was denied.",
	"forbidden":                  "The service denied this request; authentication could not be established conclusively.",
	"timeout":                    "The check timed out; this does not prove that credentials are invalid.",
	"canceled":                   "The check was canceled.",
	"dns_failed":                 "The target hostname could not be resolved.",
	"connection_refused":         "The target refused the connection.",
	"connection_failed":          "A connection to the service could not be established.",
	"trust_failed":               "The server certificate or SSH host key could not be verified.",
	"protocol_error":             "The service response did not match the expected protocol.",
	"response_limit":             "The service response exceeded the configured byte limit.",
	"probe_panic":                "A checker failed internally; credential validity is unknown.",
	"dependency_missing":         "A required OS tool or driver is unavailable.",
	"platform_unsupported":       "This check is unavailable on the current runner platform.",
	"public_endpoint":            "The endpoint also accepts requests without these credentials; authentication is unproven.",
	"service_unavailable":        "The service is unavailable; retrying may succeed later.",
	"scope_required":             "A target resource or scope is required for this check.",
	"host_unreachable":           "The target host or network is unreachable.",
	"tls_failed":                 "A secure (TLS) connection could not be established; the service may use an unsupported TLS version or is not a TLS service.",
	"unexpected_service":         "The port answered, but not as the expected service; check the port and protocol.",
	"method_not_offered":         "The server does not allow this sign-in method for this account.",
	"unsupported_algorithm":      "The server and the agent have no encryption or key-exchange method in common.",
	"additional_verification":    "The server asked for an extra sign-in step (for example a one-time code) that the test cannot complete; credential validity is unknown.",
	"key_passphrase_required":    "The private key is encrypted; supply its passphrase.",
	"key_passphrase_incorrect":   "The private key passphrase is incorrect.",
	"key_invalid":                "The private key could not be read; check that it is a complete PEM or OpenSSH private key.",
}

func failure(stage Stage, code string) Outcome {
	o := Outcome{Authentication: Unknown, Authorization: Unknown, Stage: stage, Code: code, Message: messages[code]}
	if stage == Authentication && code == "authentication_failed" {
		o.Authentication = Failed
	}
	if stage == Authorization && code == "permission_denied" {
		o.Authentication = Passed
		o.Authorization = Failed
	}
	return o
}
func authenticated() Outcome {
	return Outcome{Authentication: Passed, Authorization: Skipped, Stage: Authentication, Code: "authenticated", Message: messages["authenticated"]}
}
func authorized() Outcome {
	return Outcome{Authentication: Passed, Authorization: Passed, Stage: Authorization, Code: "read_access", Message: messages["read_access"]}
}
func networkFailure(err error) Outcome {
	if errors.Is(err, context.Canceled) {
		return failure(Connectivity, "canceled")
	}
	if errors.Is(err, context.DeadlineExceeded) {
		return failure(Connectivity, "timeout")
	}
	var dns *net.DNSError
	if errors.As(err, &dns) {
		return failure(Connectivity, "dns_failed")
	}
	var unknown x509.UnknownAuthorityError
	var invalid x509.CertificateInvalidError
	var hostname x509.HostnameError
	if errors.As(err, &unknown) || errors.As(err, &invalid) || errors.As(err, &hostname) {
		return failure(Trust, "trust_failed")
	}
	var ne net.Error
	if errors.As(err, &ne) && ne.Timeout() {
		return failure(Connectivity, "timeout")
	}
	var alert tls.AlertError
	var record tls.RecordHeaderError
	if errors.As(err, &alert) || errors.As(err, &record) || strings.Contains(err.Error(), "tls: ") {
		return failure(Connectivity, "tls_failed")
	}
	if isErrno(err, syscall.ECONNREFUSED, wsaECONNREFUSED) {
		return failure(Connectivity, "connection_refused")
	}
	if isErrno(err, syscall.EHOSTUNREACH, syscall.ENETUNREACH, wsaEHOSTUNREACH, wsaENETUNREACH) {
		return failure(Connectivity, "host_unreachable")
	}
	return failure(Connectivity, "connection_failed")
}

// Winsock error numbers; Windows socket errors never match syscall.ECONNREFUSED etc.
const (
	wsaENETUNREACH  syscall.Errno = 10051
	wsaECONNRESET   syscall.Errno = 10054
	wsaECONNREFUSED syscall.Errno = 10061
	wsaEHOSTUNREACH syscall.Errno = 10065
)

func isErrno(err error, codes ...syscall.Errno) bool {
	var errno syscall.Errno
	return errors.As(err, &errno) && slices.Contains(codes, errno)
}
func outcomeStatus(o Outcome) string {
	if o.Code == "canceled" {
		return "canceled"
	}
	if o.Authentication == Passed {
		if o.Authorization == Failed {
			return "partial"
		}
		if o.Authorization == Passed || o.Authorization == Skipped {
			return "success"
		}
		return "partial"
	}
	if o.Authentication == Unknown && (o.Stage == Authentication || o.Stage == Authorization) {
		return "inconclusive"
	}
	return "failed"
}

func sanitize(o Outcome, c Credential) Outcome {
	if o.Authentication == "" {
		o.Authentication = Unknown
	}
	if o.Authorization == "" {
		o.Authorization = Unknown
	}
	if len(o.Checks) > 32 {
		o.Checks = o.Checks[:32]
	}
	scrub := func(value string) string {
		for name, secret := range c.fields {
			if secret != "" && !strings.Contains(name, "_file") && name != "username" && name != "client_id" && name != "access_key_id" {
				value = redactSecret(value, secret, "[redacted]")
			}
		}
		value = strings.Map(func(r rune) rune {
			if r < 32 || r == 127 {
				return ' '
			}
			return r
		}, value)
		if len(value) > 512 {
			value = value[:512]
		}
		return value
	}
	o.Message = scrub(o.Message)
	o.Code = scrub(o.Code)
	for i := range o.Checks {
		o.Checks[i].Message = scrub(o.Checks[i].Message)
		o.Checks[i].Name = scrub(o.Checks[i].Name)
		o.Checks[i].Code = scrub(o.Checks[i].Code)
	}
	if len(o.Details) > 0 {
		details := make(map[string]string, len(o.Details))
		for k, v := range o.Details {
			if len(details) < 32 {
				details[scrub(k)] = scrub(v)
			}
		}
		o.Details = details
	}
	return o
}

// redactSecret also masks the trimmed and XML-escaped forms; secrets under four
// characters are masked only as whole tokens.
func redactSecret(value, secret, mask string) string {
	variants := []string{secret, strings.TrimSpace(secret), html.EscapeString(secret)}
	for _, s := range variants {
		if s == "" {
			continue
		}
		if len(s) >= 4 {
			value = strings.ReplaceAll(value, s, mask)
			continue
		}
		var b strings.Builder
		for rest := value; ; {
			at := strings.Index(rest, s)
			if at < 0 {
				b.WriteString(rest)
				break
			}
			before, after := rest[:at], rest[at+len(s):]
			if !endsInWord(before) && !startsWithWord(after) {
				b.WriteString(before)
				b.WriteString(mask)
			} else {
				b.WriteString(rest[:at+len(s)])
			}
			rest = after
		}
		value = b.String()
	}
	return value
}

func isWordByte(c byte) bool {
	return c == '_' || c >= '0' && c <= '9' || c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= 0x80
}
func endsInWord(s string) bool     { return s != "" && isWordByte(s[len(s)-1]) }
func startsWithWord(s string) bool { return s != "" && isWordByte(s[0]) }

// LoadConfig is optional. Embedding applications can pass Config and Request
// values directly to NewDefault/CheckAll without reading any file.
func LoadConfig(reader io.Reader) (Config, []Request, error) {
	config := DefaultConfig()
	doc := struct {
		Workers          int                  `json:"workers"`
		MaxRequests      int                  `json:"max_requests"`
		Timeout          hostmonitor.Duration `json:"timeout"`
		MaxResponseBytes int64                `json:"max_response_bytes"`
		Checks           []Request            `json:"checks"`
	}{Workers: config.Workers, MaxRequests: config.MaxRequests, Timeout: hostmonitor.Duration(config.Timeout), MaxResponseBytes: config.MaxResponseBytes}
	if err := configdoc.Decode(reader, 4<<20, &doc); err != nil {
		return config, nil, err
	}
	config = Config{Workers: doc.Workers, MaxRequests: doc.MaxRequests, Timeout: time.Duration(doc.Timeout), MaxResponseBytes: doc.MaxResponseBytes}
	if _, err := NewDefault(config, EnvCredentials{}); err != nil {
		return config, nil, err
	}
	if len(doc.Checks) > config.MaxRequests {
		return config, nil, errResponseLimit
	}
	return config, doc.Checks, nil
}

// Builtins returns independent protocol handlers; registering one does not open
// a connection. Unknown protocols fail instead of falling back to another one.
func Builtins(config Config) map[Kind]Probe {
	probes := hostProbes(config)
	for _, family := range []map[Kind]Probe{databaseProbes(config), httpProbes(config), cloudProbes(config)} {
		for kind, probe := range family {
			probes[kind] = probe
		}
	}
	return probes
}
func NewDefault(config Config, credentials Credentials) (*Checker, error) {
	return New(config, credentials, Builtins(config))
}

// TransportCredentials lets monitoring and credential checks share the same
// host credential provider without storing a second copy of its configuration.
type TransportCredentials struct{ Provider transport.Credentials }

func (p TransportCredentials) Resolve(ctx context.Context, ref string) (Credential, error) {
	if p.Provider == nil {
		return Credential{}, transport.ErrCredentials
	}
	c, err := p.Provider.Resolve(ctx, ref)
	if err != nil {
		return Credential{}, err
	}
	fields := map[string]string{"username": c.Username, "password": c.Password, "private_key": c.PrivateKey, "private_key_passphrase": c.PrivateKeyPassphrase, "known_hosts_file": c.KnownHostsFile, "tls_ca_file": c.TLSCAFile, "tls_cert_file": c.TLSCertFile, "tls_key_file": c.TLSKeyFile, "snmp_community": c.SNMPCommunity, "snmp_auth_password": c.SNMPAuthPassword, "snmp_privacy_password": c.SNMPPrivacyPassword}
	return NewCredential(fields), nil
}

type Protocol struct {
	Kind    Kind     `json:"kind"`
	Methods []string `json:"methods"`
	Check   string   `json:"check"`
}

// Catalog describes scope, not a claim of full monitoring permissions.
func Catalog() []Protocol {
	return []Protocol{
		{SSH, []string{"password", "private_key"}, "SSH authentication; optional fixed host read"},
		{WinRM, []string{"ntlm"}, "Windows identity; optional host, Security-log metadata or IIS read"},
		{WMI, []string{"dcom"}, "Windows DCOM identity and host read from a Windows runner"},
		{SMB, []string{"ntlm"}, "Signed SMB authentication; optional share read"},
		{SNMP, []string{"v1", "v2c", "v3"}, "System OID read; insecure/unauthenticated security levels are explicit"},
		{LDAP, []string{"simple", "starttls"}, "Verified LDAP bind and optional base-object read"},
		{VSphere, []string{"password"}, "vSphere login and session read"},
		{ESXi, []string{"password"}, "ESXi login and session read"},
		{VCenter, []string{"password"}, "vCenter Server login and session read"},
		{PostgreSQL, []string{"password"}, "Required password challenge and SELECT 1"},
		{MySQL, []string{"password"}, "Authenticated user and SELECT 1"},
		{MSSQL, []string{"password"}, "SQL login and SELECT 1"},
		{MongoDB, []string{"password"}, "Authenticated user and optional selected-database statistics read"},
		{Redis, []string{"password"}, "Unauthenticated challenge, AUTH and PING"},
		{HTTP, []string{"basic", "bearer", "api_key", "mtls"}, "Protected GET with an unauthenticated negative control"},
		{OAuth2, []string{"client_secret_basic", "client_secret_post"}, "Client-credential grant and optional protected GET"},
		{"netbox", []string{"api_key"}, "Protected device read"},
		{"meraki", []string{"api_key"}, "Protected organizations list read"},
		{"mist", []string{"bearer"}, "Protected current-user read"},
		{"fortinet", []string{"bearer"}, "Protected system-status read"},
		{"paloalto", []string{"api_key"}, "Read-only XML operation with logical success validation"},
		{AWS, []string{"access_key"}, "STS identity with static or session keys; optional named CloudWatch read"},
		{Azure, []string{"client_secret"}, "Client-credential grant; optional scoped resources read"},
		{GCP, []string{"service_account", "bearer"}, "Service-account grant or protected Monitoring read"},
		{Kubernetes, []string{"bearer", "mtls"}, "SelfSubjectReview and optional exact SelfSubjectAccessReview"},
	}
}

func credentialFile(path string) ([]byte, error) {
	f, e := os.Open(path)
	if e != nil {
		return nil, e
	}
	defer f.Close()
	info, e := f.Stat()
	if e != nil || !info.Mode().IsRegular() || info.Size() > 2<<20 {
		return nil, errors.New("invalid credential file")
	}
	b, e := io.ReadAll(io.LimitReader(f, (2<<20)+1))
	if len(b) > 2<<20 {
		return nil, errors.New("credential file limit")
	}
	return b, e
}
func tlsConfig(r Request, c Credential) (*tls.Config, error) {
	if r.Options.TLSMode == "disable" {
		if !r.Options.AllowInsecure {
			return nil, errors.New("TLS disable requires opt-in")
		}
		return nil, nil
	}
	name := r.Options.ServerName
	if name == "" {
		name = r.Target
		if u, e := url.Parse(r.Target); e == nil && u.Hostname() != "" {
			name = u.Hostname()
		}
	}
	config := &tls.Config{MinVersion: tls.VersionTLS12, ServerName: name}
	if r.Options.TLSMode == "unverified" {
		if !r.Options.AllowInsecure {
			return nil, errors.New("unverified TLS requires opt-in")
		}
		config.InsecureSkipVerify = true
		config.MinVersion = tls.VersionTLS10
		config.CipherSuites = legacyCipherSuites()
	} else if file := c.Get("tls_ca_file"); file != "" {
		data, e := credentialFile(file)
		if e != nil {
			return nil, e
		}
		roots, e := x509.SystemCertPool()
		if e != nil {
			roots = x509.NewCertPool()
		}
		if !roots.AppendCertsFromPEM(data) {
			return nil, errors.New("invalid CA")
		}
		config.RootCAs = roots
	}
	certFile, keyFile := c.Get("tls_cert_file"), c.Get("tls_key_file")
	if certFile != "" || keyFile != "" {
		cert, e := credentialFile(certFile)
		if e != nil {
			return nil, e
		}
		key, e := credentialFile(keyFile)
		if e != nil {
			return nil, e
		}
		pair, e := tls.X509KeyPair(cert, key)
		if e != nil {
			return nil, e
		}
		config.Certificates = []tls.Certificate{pair}
	}
	return config, nil
}

// legacyCipherSuites adds the suites older ESXi and Windows hosts need, never RC4.
func legacyCipherSuites() []uint16 {
	var ids []uint16
	for _, list := range [][]*tls.CipherSuite{tls.CipherSuites(), tls.InsecureCipherSuites()} {
		for _, s := range list {
			if !strings.Contains(s.Name, "RC4") {
				ids = append(ids, s.ID)
			}
		}
	}
	return ids
}

func address(r Request, defaultPort int) string {
	port := r.Port
	if port == 0 {
		port = defaultPort
	}
	return net.JoinHostPort(r.Target, strconv.Itoa(port))
}
func dialTCP(ctx context.Context, r Request, c Credential, defaultPort int, secure bool) (net.Conn, error) {
	d := &net.Dialer{}
	if !secure {
		return d.DialContext(ctx, "tcp", address(r, defaultPort))
	}
	config, e := tlsConfig(r, c)
	if e != nil {
		return nil, e
	}
	if config == nil {
		return d.DialContext(ctx, "tcp", address(r, defaultPort))
	}
	return (&tls.Dialer{NetDialer: d, Config: config}).DialContext(ctx, "tcp", address(r, defaultPort))
}
func bindContext(ctx context.Context, conn net.Conn) func() bool {
	if deadline, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(deadline)
	}
	return context.AfterFunc(ctx, func() { _ = conn.Close() })
}
