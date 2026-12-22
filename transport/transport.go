// Package transport executes collector commands without logging command data or credentials.
package transport

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"log/slog"
	"net"
	"os"
	"os/exec"
	"regexp"
	"strings"
	"sync"
	"time"

	hostmonitor "github.com/Ceburu-Systems-Inc/ceburu-host-monitor"
)

type Command struct {
	// SeparateStderr keeps diagnostics out of machine-readable stdout.
	SeparateStderr bool
	Program        string
	Args           []string
	Stdin          []byte
	// Raw sends Program over SSH as the remote command line as it is, for a login shell that is not
	// POSIX (the vCenter appliance shell); it takes no Args, and no other transport runs it.
	Raw bool
}

type Executor interface {
	Run(context.Context, hostmonitor.Target, Command, int) ([]byte, error)
}

// Credential is runtime-only; it must never be included in telemetry or logs.
type Credential struct {
	Username, Password, PrivateKey, PrivateKeyPassphrase, KnownHostsFile string `json:"-"`
	TLSCAFile, TLSCertFile, TLSKeyFile                                   string `json:"-"`
	SNMPCommunity, SNMPAuthPassword, SNMPPrivacyPassword                 string `json:"-"`
	// SNMPv3 security level (noAuthNoPriv, authNoPriv, authPriv) and protocols; empty means the strongest default.
	SNMPSecurityLevel, SNMPAuthProtocol, SNMPPrivacyProtocol string `json:"-"`
}

func (Credential) String() string       { return "[redacted credential]" }
func (Credential) GoString() string     { return "[redacted credential]" }
func (Credential) LogValue() slog.Value { return slog.StringValue("[redacted credential]") }

type Credentials interface {
	Resolve(context.Context, string) (Credential, error)
}

var (
	ErrOutputLimit = errors.New("command output limit exceeded")
	ErrCommand     = errors.New("command execution failed")
	ErrCredentials = errors.New("credentials unavailable or invalid")
	ErrUnsupported = errors.New("unsupported transport or command")
)

type Default struct{ credentials Credentials }

func New(credentials Credentials) *Default { return &Default{credentials: credentials} }

type EnvCredentials struct{}

var credentialReference = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]{0,127}$`)

func (EnvCredentials) Resolve(ctx context.Context, ref string) (Credential, error) {
	if err := ctx.Err(); err != nil {
		return Credential{}, err
	}
	if !credentialReference.MatchString(ref) {
		return Credential{}, ErrCredentials
	}
	value := func(suffix string) string { return os.Getenv(ref + "_" + suffix) }
	c := Credential{Username: value("USERNAME"), Password: value("PASSWORD"), PrivateKey: value("PRIVATE_KEY"), PrivateKeyPassphrase: value("PRIVATE_KEY_PASSPHRASE"), KnownHostsFile: value("KNOWN_HOSTS_FILE"), TLSCAFile: value("TLS_CA_FILE"), TLSCertFile: value("TLS_CERT_FILE"), TLSKeyFile: value("TLS_KEY_FILE"), SNMPCommunity: value("SNMP_COMMUNITY"), SNMPAuthPassword: value("SNMP_AUTH_PASSWORD"), SNMPPrivacyPassword: value("SNMP_PRIVACY_PASSWORD"),
		SNMPSecurityLevel: value("SNMP_SECURITY_LEVEL"), SNMPAuthProtocol: value("SNMP_AUTH_PROTOCOL"), SNMPPrivacyProtocol: value("SNMP_PRIVACY_PROTOCOL")}
	if c == (Credential{}) {
		return Credential{}, ErrCredentials
	}
	return c, nil
}

func (d *Default) Run(ctx context.Context, target hostmonitor.Target, command Command, maxOutputBytes int) ([]byte, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if maxOutputBytes <= 0 || command.Program == "" || strings.ContainsRune(command.Program, 0) || command.Raw && target.Transport != "ssh" {
		return nil, ErrCommand
	}
	for _, arg := range command.Args {
		if strings.ContainsRune(arg, 0) {
			return nil, ErrCommand
		}
	}
	switch target.Transport {
	case "", "local":
		return runLocal(ctx, command, maxOutputBytes)
	case "ssh", "winrm", "wmi":
		if d == nil || d.credentials == nil || len(target.CredentialPool()) == 0 {
			return nil, ErrCredentials
		}
		if target.Address == "" || target.Port < 0 || target.Port > 65535 {
			return nil, ErrCommand
		}
		return WithCredentials(ctx, d.credentials, target, func(credential Credential) ([]byte, error) {
			switch target.Transport {
			case "ssh":
				return runSSH(ctx, target, command, maxOutputBytes, credential)
			case "winrm":
				return runWinRM(ctx, target, command, maxOutputBytes, credential)
			default:
				return runWMI(ctx, target, command, maxOutputBytes, credential)
			}
		})
	default:
		return nil, ErrUnsupported
	}
}

// credentialHash identifies a credential in connection-pool keys without keeping the secret, so a
// rotated password gets a new connection.
func credentialHash(c Credential) string {
	sum := sha256.Sum256([]byte(strings.Join([]string{c.Username, c.Password, c.PrivateKey, c.PrivateKeyPassphrase, c.KnownHostsFile, c.TLSCAFile, c.TLSCertFile, c.TLSKeyFile}, "\x00")))
	return hex.EncodeToString(sum[:8])
}

// connectFailure names why a remote connection failed (dns_failed, trust_failed,
// credential_check_failed or unreachable), so the poll's health says what to fix. The cause stays
// reachable through errors.Is but never reaches telemetry.
func connectFailure(ctx context.Context, err error) error {
	if ctx.Err() != nil {
		return ctx.Err()
	}
	var dns *net.DNSError
	var certificate *tls.CertificateVerificationError
	var authority x509.UnknownAuthorityError
	var hostname x509.HostnameError
	code := "unreachable"
	switch {
	case errors.As(err, &dns):
		code = "dns_failed"
	case errors.As(err, &certificate) || errors.As(err, &authority) || errors.As(err, &hostname):
		code = "trust_failed"
	case errors.Is(err, ErrCredentials) || strings.Contains(err.Error(), "unable to authenticate"):
		code = "credential_check_failed"
	}
	return &hostmonitor.CollectionError{Code: code, Cause: err}
}

// CloseIdle closes every pooled SSH connection; call it when monitoring stops.
func CloseIdle() {
	sshPool.Lock()
	for key, p := range sshPool.clients {
		p.client.Close()
		delete(sshPool.clients, key)
	}
	sshPool.Unlock()
}

// limitedOutput drains excess bytes without retaining them or blocking the child.
type limitedOutput struct {
	mu       sync.Mutex
	data     []byte
	max      int
	exceeded bool
	cancel   context.CancelFunc
}

func (b *limitedOutput) Write(p []byte) (int, error) {
	b.mu.Lock()
	n := len(p)
	remaining := b.max - len(b.data)
	if len(p) > remaining {
		p = p[:remaining]
		b.exceeded = true
	}
	b.data = append(b.data, p...)
	exceeded := b.exceeded
	b.mu.Unlock()
	if exceeded && b.cancel != nil {
		b.cancel()
	}
	return n, nil
}
func (b *limitedOutput) result(ctx context.Context, err error) ([]byte, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.exceeded {
		return b.data, ErrOutputLimit
	}
	if ctx.Err() != nil {
		return b.data, ctx.Err()
	}
	if err != nil {
		return b.data, ErrCommand
	}
	return b.data, nil
}

func runLocal(ctx context.Context, command Command, max int) ([]byte, error) {
	runCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	cmd := exec.CommandContext(runCtx, command.Program, command.Args...)
	configureProcess(cmd)
	cmd.Stdin = bytes.NewReader(command.Stdin)
	output, diagnostics := commandOutputs(command, max, cancel)
	cmd.Stdout = output
	cmd.Stderr = diagnostics
	cmd.WaitDelay = 3 * time.Second
	cmd.Cancel = func() error { return killProcessTree(cmd) }
	err := cmd.Run()
	return outputResult(ctx, output, diagnostics, err)
}

func commandOutputs(command Command, max int, cancel context.CancelFunc) (*limitedOutput, *limitedOutput) {
	output := &limitedOutput{max: max, cancel: cancel}
	if !command.SeparateStderr {
		return output, output
	}
	return output, &limitedOutput{max: min(max, 64<<10), cancel: cancel}
}
func outputResult(ctx context.Context, output, diagnostics *limitedOutput, err error) ([]byte, error) {
	if _, diagnosticErr := diagnostics.result(ctx, nil); diagnosticErr == ErrOutputLimit {
		return output.data, ErrOutputLimit
	}
	return output.result(ctx, err)
}
