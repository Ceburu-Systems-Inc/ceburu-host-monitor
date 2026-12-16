package credtest

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/url"
	"os/exec"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unicode/utf16"

	"github.com/Azure/go-ntlmssp"
	ber "github.com/go-asn1-ber/asn1-ber"
	"github.com/go-ldap/ldap/v3"
	"github.com/gosnmp/gosnmp"
	"github.com/hirochachacha/go-smb2"
	"github.com/masterzen/winrm"
	"github.com/masterzen/winrm/soap"
	"github.com/vmware/govmomi"
	"github.com/vmware/govmomi/session"
	"github.com/vmware/govmomi/vim25"
	vimsoap "github.com/vmware/govmomi/vim25/soap"
	"github.com/vmware/govmomi/vim25/types"
	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/knownhosts"
)

func hostProbes(config Config) map[Kind]Probe {
	return map[Kind]Probe{SSH: ProbeFunc(func(ctx context.Context, r Request, c Credential) Outcome { return checkSSH(ctx, r, c, config) }), WinRM: ProbeFunc(func(ctx context.Context, r Request, c Credential) Outcome { return checkWinRM(ctx, r, c, config) }), WMI: ProbeFunc(checkWMI), SMB: ProbeFunc(func(ctx context.Context, r Request, c Credential) Outcome { return checkSMB(ctx, r, c, config) }), SNMP: ProbeFunc(func(ctx context.Context, r Request, c Credential) Outcome { return checkSNMPBounded(ctx, r, c, config) }), LDAP: ProbeFunc(func(ctx context.Context, r Request, c Credential) Outcome { return checkLDAP(ctx, r, c, config) }), VSphere: ProbeFunc(func(ctx context.Context, r Request, c Credential) Outcome { return checkVSphere(ctx, r, c, config) }), ESXi: ProbeFunc(func(ctx context.Context, r Request, c Credential) Outcome { return checkVSphere(ctx, r, c, config) })}
}

func checkSSH(ctx context.Context, r Request, c Credential, config Config) Outcome {
	if c.Get("username") == "" || c.Get("known_hosts_file") == "" {
		return failure(Configuration, "invalid_configuration")
	}
	if r.Options.Capability != "" && r.Options.Capability != "host" {
		return failure(Configuration, "invalid_configuration")
	}
	if _, err := credentialFile(c.Get("known_hosts_file")); err != nil {
		return failure(Configuration, "credentials_unavailable")
	}
	verify, err := knownhosts.New(c.Get("known_hosts_file"))
	if err != nil {
		return failure(Configuration, "credentials_unavailable")
	}
	var auth ssh.AuthMethod
	attempted := false
	method := r.Options.AuthMethod
	if method == "" {
		if c.Get("private_key") != "" {
			method = "private_key"
		} else {
			method = "password"
		}
	}
	switch method {
	case "password":
		if c.Get("password") == "" {
			return failure(Configuration, "invalid_configuration")
		}
		auth = ssh.PasswordCallback(func() (string, error) { attempted = true; return c.Get("password"), nil })
	case "private_key", "publickey":
		var signer ssh.Signer
		if c.Get("private_key_passphrase") != "" {
			signer, err = ssh.ParsePrivateKeyWithPassphrase([]byte(c.Get("private_key")), []byte(c.Get("private_key_passphrase")))
		} else {
			signer, err = ssh.ParsePrivateKey([]byte(c.Get("private_key")))
		}
		if err != nil {
			return failure(Configuration, "credentials_unavailable")
		}
		auth = ssh.PublicKeysCallback(func() ([]ssh.Signer, error) { attempted = true; return []ssh.Signer{signer}, nil })
	default:
		return failure(Configuration, "unsupported_authentication")
	}
	conn, err := (&net.Dialer{}).DialContext(ctx, "tcp", address(r, 22))
	if err != nil {
		return hostNetworkFailure(err)
	}
	defer conn.Close()
	stop := bindContext(ctx, conn)
	defer stop()
	trustFailed := false
	clientConn, chans, reqs, err := ssh.NewClientConn(conn, address(r, 22), &ssh.ClientConfig{User: c.Get("username"), Auth: []ssh.AuthMethod{auth}, HostKeyCallback: func(host string, remote net.Addr, key ssh.PublicKey) error {
		e := verify(host, remote, key)
		trustFailed = e != nil
		return e
	}})
	if err != nil {
		if trustFailed {
			return failure(Trust, "trust_failed")
		}
		if strings.Contains(err.Error(), "unable to authenticate") {
			return failure(Authentication, "authentication_failed")
		}
		return hostNetworkFailure(err)
	}
	client := ssh.NewClient(clientConn, chans, reqs)
	defer client.Close()
	if !attempted {
		return failure(Authentication, "public_endpoint")
	}
	if r.Options.Capability == "" {
		return authenticated()
	}
	session, err := client.NewSession()
	if err != nil {
		return permissionOutcome(err)
	}
	defer session.Close()
	output := &hostOutput{max: config.MaxResponseBytes, cancel: func() { _ = conn.Close() }}
	session.Stdout = output
	session.Stderr = output
	err = session.Run("id -u")
	output.mu.Lock()
	exceeded := output.exceeded
	output.mu.Unlock()
	if exceeded {
		o := failure(Authorization, "response_limit")
		o.Authentication = Passed
		return o
	}
	if err != nil {
		return permissionOutcome(err)
	}
	return authorized()
}

func permissionOutcome(err error) Outcome {
	var ne net.Error
	if errors.As(err, &ne) || errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
		o := hostNetworkFailure(err)
		o.Authentication = Passed
		return o
	}
	var channel *ssh.OpenChannelError
	if errors.As(err, &channel) && channel.Reason == ssh.Prohibited {
		return failure(Authorization, "permission_denied")
	}
	var exit *ssh.ExitError
	if errors.As(err, &exit) {
		if exit.ExitStatus() == 126 {
			return failure(Authorization, "permission_denied")
		}
		if exit.ExitStatus() == 127 {
			o := failure(Authorization, "dependency_missing")
			o.Authentication = Passed
			return o
		}
	}
	o := failure(Authorization, "protocol_error")
	o.Authentication = Passed
	return o
}

// hostOutput discards all command text while bounding bytes received.
type hostOutput struct {
	mu                sync.Mutex
	n, max            int64
	exceeded, capture bool
	data              []byte
	cancel            context.CancelFunc
}

func (w *hostOutput) Write(p []byte) (int, error) {
	w.mu.Lock()
	w.n += int64(len(p))
	w.exceeded = w.n > w.max
	if w.capture {
		remaining := w.max - int64(len(w.data))
		n := min(int64(len(p)), remaining)
		w.data = append(w.data, p[:n]...)
	}
	exceeded := w.exceeded
	w.mu.Unlock()
	if exceeded {
		w.cancel()
	}
	return len(p), nil
}

type hostWinRM struct {
	mu       sync.Mutex
	ctx      context.Context
	url      string
	c        Credential
	client   *http.Client
	max      int64
	last     Outcome
	accepted bool
	auth     *hostHTTPAuth
}

type hostHTTPAuth struct {
	base      http.RoundTripper
	attempted atomic.Bool
}

func (t *hostHTTPAuth) RoundTrip(r *http.Request) (*http.Response, error) {
	value := r.Header.Get("Authorization")
	for _, prefix := range []string{"NTLM ", "Negotiate "} {
		if strings.HasPrefix(value, prefix) {
			data, e := base64.StdEncoding.DecodeString(strings.TrimPrefix(value, prefix))
			if e == nil && len(data) >= 12 && string(data[:8]) == "NTLMSSP\x00" && binary.LittleEndian.Uint32(data[8:12]) == 3 {
				t.attempted.Store(true)
			}
		}
	}
	return t.base.RoundTrip(r)
}

func (w *hostWinRM) Transport(*winrm.Endpoint) error { return nil }
func (w *hostWinRM) Post(_ *winrm.Client, message *soap.SoapMessage) (string, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	req, err := http.NewRequestWithContext(w.ctx, http.MethodPost, w.url, strings.NewReader(message.String()))
	if err != nil {
		return "", err
	}
	req.Header.Set("Content-Type", "application/soap+xml;charset=UTF-8")
	req.SetBasicAuth(w.c.Get("username"), w.c.Get("password"))
	response, err := w.client.Do(req)
	if err != nil {
		w.last = hostNetworkFailure(err)
		return "", err
	}
	defer response.Body.Close()
	switch response.StatusCode {
	case http.StatusUnauthorized:
		w.last = failure(Authentication, "authentication_failed")
		return "", errors.New("authentication rejected")
	case http.StatusForbidden:
		if w.accepted {
			w.last = failure(Authorization, "permission_denied")
		} else {
			w.last = failure(Authentication, "forbidden")
		}
		return "", errors.New("request denied")
	case http.StatusOK:
		if w.auth != nil && !w.auth.attempted.Load() {
			w.last = failure(Authentication, "public_endpoint")
			return "", errors.New("authentication not requested")
		}
		w.accepted = true
	default:
		w.last = failure(Authentication, "protocol_error")
		return "", errors.New("unexpected HTTP status")
	}
	data, err := io.ReadAll(io.LimitReader(response.Body, w.max+1))
	if err != nil {
		return "", err
	}
	if int64(len(data)) > w.max {
		w.last = failure(Authentication, "response_limit")
		return "", errHostResponseLimit
	}
	return string(data), nil
}

func encodedHostScript(script string) string {
	units := utf16.Encode([]rune(script))
	b := make([]byte, len(units)*2)
	for i, u := range units {
		binary.LittleEndian.PutUint16(b[i*2:], u)
	}
	return base64.StdEncoding.EncodeToString(b)
}

func checkWinRM(ctx context.Context, r Request, c Credential, config Config) Outcome {
	if c.Get("username") == "" || c.Get("password") == "" {
		return failure(Configuration, "invalid_configuration")
	}
	if r.Options.Domain != "" && !strings.ContainsAny(c.Get("username"), "\\@") {
		fields := make(map[string]string, len(c.fields))
		for k, v := range c.fields {
			fields[k] = v
		}
		fields["username"] = r.Options.Domain + "\\" + c.Get("username")
		c = NewCredential(fields)
	}
	if r.Options.AuthMethod != "" && r.Options.AuthMethod != "ntlm" {
		return failure(Configuration, "unsupported_authentication")
	}
	capability := ""
	switch r.Options.Capability {
	case "":
	case "host":
		capability = "Get-CimInstance Win32_OperatingSystem -ErrorAction Stop | Out-Null"
	case "security_log":
		capability = "Get-WinEvent -ListLog Security -ErrorAction Stop | Out-Null"
	case "iis":
		capability = "Import-Module WebAdministration -ErrorAction Stop; Get-Website -ErrorAction Stop | Select-Object -First 1 | Out-Null"
	default:
		return failure(Configuration, "invalid_configuration")
	}
	tc, err := tlsConfig(r, c)
	if err != nil {
		return failure(Configuration, "credentials_unavailable")
	}
	if tc == nil {
		return failure(Configuration, "invalid_configuration")
	}
	port := r.Port
	if port == 0 {
		port = 5986
	}
	host := r.Target
	if strings.Contains(host, "://") {
		u, e := url.Parse(host)
		if e != nil || u.Scheme != "https" || (u.Path != "" && u.Path != "/wsman") {
			return failure(Configuration, "invalid_configuration")
		}
		host = u.Hostname()
		if r.Port == 0 && u.Port() != "" {
			return failure(Configuration, "invalid_configuration")
		}
	}
	target := r
	target.Target = host
	target.Port = port
	tr := &http.Transport{TLSClientConfig: tc, DialContext: (&net.Dialer{}).DialContext, TLSHandshakeTimeout: 10 * time.Second, ResponseHeaderTimeout: 10 * time.Second, MaxResponseHeaderBytes: 32768}
	defer tr.CloseIdleConnections()
	authTracker := &hostHTTPAuth{base: tr}
	var round http.RoundTripper = &ntlmssp.Negotiator{RoundTripper: authTracker}
	runCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	w := &hostWinRM{ctx: runCtx, url: "https://" + address(target, 5986) + "/wsman", c: c, max: config.MaxResponseBytes, auth: authTracker, client: &http.Client{Transport: round, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}}
	params := winrm.NewParameters("PT5S", "en-US", 153600)
	params.TransportDecorator = func() winrm.Transporter { return w }
	client, err := winrm.NewClientWithParameters(winrm.NewEndpoint(host, port, true, false, nil, nil, nil, 10*time.Second), c.Get("username"), c.Get("password"), params)
	if err != nil {
		return failure(Configuration, "invalid_configuration")
	}
	output := &hostOutput{max: config.MaxResponseBytes, cancel: cancel}
	// Distinct exit code preserves a successful identity query when a read is denied.
	script := `$ErrorActionPreference='Stop'; $ProgressPreference='SilentlyContinue'; try { [void][Security.Principal.WindowsIdentity]::GetCurrent().User.Value } catch { exit 41 }; `
	if capability != "" {
		script += `try { ` + capability + ` } catch { if($_.Exception -is [UnauthorizedAccessException] -or (([long]$_.Exception.HResult -band 0xffffffffL) -eq 0x80070005L) -or $_.CategoryInfo.Category -eq 'PermissionDenied'){exit 42}; exit 43 }; `
	}
	script += "exit 0"
	code, err := client.RunWithContext(runCtx, "powershell.exe -NoLogo -NoProfile -NonInteractive -EncodedCommand "+encodedHostScript(script), output, output)
	output.mu.Lock()
	exceeded := output.exceeded
	output.mu.Unlock()
	if exceeded {
		return failure(Authentication, "response_limit")
	}
	// Shell cleanup errors cannot erase a completed identity/read check.
	if err == nil {
		switch code {
		case 0:
			if capability != "" {
				return authorized()
			}
			return authenticated()
		case 42:
			return failure(Authorization, "permission_denied")
		case 43:
			o := failure(Authorization, "protocol_error")
			o.Authentication = Passed
			return o
		}
	}
	if w.last.Code != "" {
		return w.last
	}
	if err != nil {
		if ctx.Err() != nil {
			return hostNetworkFailure(ctx.Err())
		}
		return failure(Authentication, "protocol_error")
	}
	return failure(Authentication, "protocol_error")
}

func checkWMI(ctx context.Context, r Request, c Credential) Outcome {
	if c.Get("username") == "" || c.Get("password") == "" || r.Port != 0 {
		return failure(Configuration, "invalid_configuration")
	}
	if r.Options.AuthMethod != "" && r.Options.AuthMethod != "dcom" {
		return failure(Configuration, "unsupported_authentication")
	}
	if r.Options.Capability != "" && r.Options.Capability != "host" {
		return failure(Configuration, "invalid_configuration")
	}
	if runtime.GOOS != "windows" {
		return failure(Configuration, "platform_unsupported")
	}
	if _, err := exec.LookPath("powershell.exe"); err != nil {
		return failure(Configuration, "dependency_missing")
	}
	username := c.Get("username")
	if r.Options.Domain != "" && !strings.ContainsAny(username, "\\@") {
		username = r.Options.Domain + "\\" + username
	}
	input, _ := json.Marshal(map[string]string{"target": r.Target, "username": username, "password": c.Get("password")})
	runCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	cmd := exec.CommandContext(runCtx, "powershell.exe", "-NoLogo", "-NoProfile", "-NonInteractive", "-EncodedCommand", encodedHostScript(wmiCredentialScript))
	cmd.Stdin = bytes.NewReader(input)
	cmd.WaitDelay = time.Second
	output := &hostOutput{max: 4096, cancel: cancel, capture: true}
	diagnostics := &hostOutput{max: 4096, cancel: cancel}
	cmd.Stdout = output
	cmd.Stderr = diagnostics
	err := cmd.Run()
	if ctx.Err() != nil {
		return hostNetworkFailure(ctx.Err())
	}
	if output.exceeded || diagnostics.exceeded {
		return failure(Authentication, "response_limit")
	}
	if err != nil {
		return failure(Authentication, "protocol_error")
	}
	var envelope struct {
		Code string `json:"code"`
	}
	if json.Unmarshal(output.data, &envelope) != nil {
		return failure(Authentication, "protocol_error")
	}
	switch envelope.Code {
	case "accepted":
		if r.Options.Capability != "" {
			return authorized()
		}
		return authenticated()
	case "rejected":
		return failure(Authentication, "authentication_failed")
	case "denied":
		return failure(Authentication, "forbidden")
	case "unreachable":
		return failure(Connectivity, "connection_failed")
	default:
		return failure(Authentication, "protocol_error")
	}
}

const wmiCredentialScript = `$ErrorActionPreference='Stop'
$ProgressPreference='SilentlyContinue'
$env:PSModulePath=Join-Path $PSHOME 'Modules'
[Console]::InputEncoding=New-Object Text.UTF8Encoding($false)
$r=[Console]::In.ReadToEnd() | ConvertFrom-Json
$session=$null
try {
 $secret=ConvertTo-SecureString $r.password -AsPlainText -Force
 $credential=New-Object Management.Automation.PSCredential($r.username,$secret)
 $session=New-CimSession -ComputerName $r.target -Credential $credential -SessionOption (New-CimSessionOption -Protocol Dcom) -OperationTimeoutSec 10
 Get-CimInstance Win32_OperatingSystem -CimSession $session -OperationTimeoutSec 10 | Select-Object -First 1 | Out-Null
 [Console]::Out.Write('{"code":"accepted"}')
} catch {
 $code='protocol'
 $errorCode=([long]$_.Exception.HResult -band 0xffffffffL)
 if($errorCode -eq 0x8007052eL){$code='rejected'}
 elseif($errorCode -eq 0x80070005L -or $_.Exception.NativeErrorCode -eq 2){$code='denied'}
 elseif($errorCode -eq 0x800706baL){$code='unreachable'}
 [Console]::Out.Write((@{code=$code} | ConvertTo-Json -Compress))
} finally {if($session){Remove-CimSession $session -ErrorAction SilentlyContinue}}
`

func checkSMB(ctx context.Context, r Request, c Credential, config Config) Outcome {
	if c.Get("username") == "" || c.Get("password") == "" {
		return failure(Configuration, "invalid_configuration")
	}
	if r.Options.AuthMethod != "" && r.Options.AuthMethod != "ntlm" {
		return failure(Configuration, "unsupported_authentication")
	}
	if r.Options.Capability != "" && r.Options.Capability != "read" && r.Options.Capability != "ipc" {
		return failure(Configuration, "invalid_configuration")
	}
	share := r.Options.Path
	if r.Options.Capability == "ipc" {
		share = "IPC$"
	}
	if r.Options.Capability == "read" && share == "" {
		return failure(Configuration, "scope_required")
	}
	if strings.ContainsAny(share, "/\\\x00") {
		return failure(Configuration, "invalid_configuration")
	}
	conn, err := (&net.Dialer{}).DialContext(ctx, "tcp", address(r, 445))
	if err != nil {
		return hostNetworkFailure(err)
	}
	defer conn.Close()
	stop := bindContext(ctx, conn)
	defer stop()
	dialer := smb2.Dialer{Initiator: &smb2.NTLMInitiator{User: c.Get("username"), Password: c.Get("password"), Domain: r.Options.Domain}, Negotiator: smb2.Negotiator{RequireMessageSigning: true}}
	session, err := dialer.DialContext(ctx, &hostPacketConn{Conn: conn, protocol: "smb", left: config.MaxResponseBytes})
	if err != nil {
		return smbFailure(err, false)
	}
	session = session.WithContext(ctx)
	defer session.Logoff()
	if share == "" {
		return authenticated()
	}
	mounted, err := session.Mount(share)
	if err != nil {
		return smbFailure(err, true)
	}
	mounted = mounted.WithContext(ctx)
	defer mounted.Umount()
	if share != "IPC$" {
		if _, err = mounted.Stat("."); err != nil {
			return smbFailure(err, true)
		}
	}
	return authorized()
}

func smbFailure(err error, loggedIn bool) Outcome {
	var response *smb2.ResponseError
	if errors.As(err, &response) {
		switch uint32(response.Code) {
		case 0xc000006d, 0xc000006a, 0xc0000064, 0xc0000234, 0xc0000072, 0xc0000071, 0xc0000193, 0xc0000224:
			return failure(Authentication, "authentication_failed")
		case 0xc0000022:
			if loggedIn {
				return failure(Authorization, "permission_denied")
			}
			return failure(Authentication, "forbidden")
		}
		o := failure(Authentication, "protocol_error")
		if loggedIn {
			o.Stage = Authorization
			o.Authentication = Passed
		}
		return o
	}
	o := hostNetworkFailure(err)
	if loggedIn {
		o.Authentication = Passed
	}
	return o
}

// OpenLDAP verifies trust and performs exactly one bind. The caller owns Close.
// Cancellation closes the socket; Close releases its cancellation callback.
// maxResponseBytes bounds bind and all subsequent pages cumulatively.
func OpenLDAP(ctx context.Context, r Request, c Credential, maxResponseBytes int64) (*ldap.Conn, Outcome) {
	if maxResponseBytes < 1024 || maxResponseBytes > 16<<20 || c.Get("username") == "" || c.Get("password") == "" {
		return nil, failure(Configuration, "invalid_configuration")
	}
	method := strings.ToLower(r.Options.AuthMethod)
	if method != "" && method != "simple" && method != "starttls" {
		return nil, failure(Configuration, "unsupported_authentication")
	}
	tc, err := tlsConfig(r, c)
	if err != nil {
		return nil, failure(Configuration, "credentials_unavailable")
	}
	startTLS := method == "starttls"
	if startTLS && tc == nil {
		return nil, failure(Configuration, "invalid_configuration")
	}
	port := 636
	if startTLS || tc == nil {
		port = 389
	}
	raw, err := dialTCP(ctx, r, c, port, !startTLS)
	if err != nil {
		return nil, hostNetworkFailure(err)
	}
	managed := &hostLDAPConn{Conn: raw, stop: bindContext(ctx, raw)}
	opened := false
	defer func() {
		if !opened {
			managed.Close()
		}
	}()
	var conn net.Conn = managed
	budget := maxResponseBytes
	if startTLS {
		request := append([]byte{0x30, 0x1d, 0x02, 0x01, 0x01, 0x77, 0x18, 0x80, 0x16}, []byte("1.3.6.1.4.1.1466.20037")...)
		if _, err = conn.Write(request); err != nil {
			return nil, hostNetworkFailure(err)
		}
		framed := &hostPacketConn{Conn: conn, protocol: "ldap", left: budget}
		packet, e := ber.ReadPacket(framed)
		if e != nil {
			return nil, hostNetworkFailure(e)
		}
		budget = framed.left
		if len(packet.Children) < 2 || packet.Children[1].Tag != 24 || len(packet.Children[1].Children) < 1 || packet.Children[1].Children[0].Value != int64(0) {
			return nil, failure(Trust, "protocol_error")
		}
		secure := tls.Client(conn, tc)
		if err = secure.HandshakeContext(ctx); err != nil {
			return nil, hostNetworkFailure(err)
		}
		conn = secure
	}
	l := ldap.NewConn(&hostPacketConn{Conn: conn, protocol: "ldap", left: budget}, tc != nil)
	l.Start()
	if err = l.Bind(c.Get("username"), c.Get("password")); err != nil {
		l.Close()
		return nil, ldapBindFailure(err)
	}
	opened = true
	return l, authenticated()
}

type hostLDAPConn struct {
	net.Conn
	stop func() bool
}

func (c *hostLDAPConn) Close() error { c.stop(); return c.Conn.Close() }

func ldapBindFailure(err error) Outcome {
	var le *ldap.Error
	if errors.As(err, &le) {
		switch le.ResultCode {
		case ldap.LDAPResultInvalidCredentials, ldap.LDAPResultInappropriateAuthentication:
			return failure(Authentication, "authentication_failed")
		case ldap.LDAPResultInsufficientAccessRights:
			return failure(Authentication, "forbidden")
		case ldap.LDAPResultUnavailable:
			return failure(Connectivity, "service_unavailable")
		}
	}
	return hostNetworkFailure(err)
}

// LDAPRead binds over verified TLS and reads one entry. An empty DN selects RootDSE.
func LDAPRead(ctx context.Context, host string, port int, baseDN string, startTLS bool, credential Credential, responseLimit int64) Outcome {
	options := Options{Capability: "root_dse"}
	if baseDN != "" {
		options.Capability = "read"
		options.BaseDN = baseDN
	}
	if startTLS {
		options.AuthMethod = "starttls"
	}
	request := Request{ID: "ldap_response", Kind: LDAP, Target: host, Port: port, CredentialRef: "monitor", Options: options}
	if validateRequest(request) != nil || strings.Contains(host, "://") {
		return failure(Configuration, "invalid_configuration")
	}
	return checkLDAP(ctx, request, credential, Config{MaxResponseBytes: responseLimit})
}

func checkLDAP(ctx context.Context, r Request, c Credential, config Config) Outcome {
	if r.Options.Capability != "" && r.Options.Capability != "read" && r.Options.Capability != "root_dse" {
		return failure(Configuration, "invalid_configuration")
	}
	if r.Options.Capability == "read" && r.Options.BaseDN == "" {
		return failure(Configuration, "scope_required")
	}
	l, outcome := OpenLDAP(ctx, r, c, config.MaxResponseBytes)
	if l == nil {
		return outcome
	}
	defer l.Close()
	if r.Options.BaseDN == "" && r.Options.Capability == "" {
		return outcome
	}
	response, err := l.Search(ldap.NewSearchRequest(r.Options.BaseDN, ldap.ScopeBaseObject, ldap.NeverDerefAliases, 1, 5, false, "(objectClass=*)", []string{"1.1"}, nil))
	if err != nil {
		var le *ldap.Error
		if errors.As(err, &le) && le.ResultCode == ldap.LDAPResultInsufficientAccessRights {
			return failure(Authorization, "permission_denied")
		}
		out := hostNetworkFailure(err)
		out.Stage = Authorization
		out.Authentication = Passed
		return out
	}
	if len(response.Entries) != 1 {
		out := failure(Authorization, "protocol_error")
		out.Authentication = Passed
		return out
	}
	return authorized()
}

func snmpClient(ctx context.Context, r Request, c Credential) (*gosnmp.GoSNMP, Outcome) {
	port := r.Port
	if port == 0 {
		port = 161
	}
	g := &gosnmp.GoSNMP{Target: r.Target, Port: uint16(port), Transport: "udp", Context: ctx, Timeout: 5 * time.Second, Retries: 0, MaxOids: 1}
	switch strings.ToLower(r.Options.SNMPVersion) {
	case "1", "2c":
		if !r.Options.AllowInsecure || c.Get("snmp_community") == "" {
			return nil, failure(Configuration, "invalid_configuration")
		}
		g.Version = gosnmp.Version2c
		if r.Options.SNMPVersion == "1" {
			g.Version = gosnmp.Version1
		}
		g.Community = c.Get("snmp_community")
	case "", "3":
		if c.Get("username") == "" {
			return nil, failure(Configuration, "invalid_configuration")
		}
		g.Version = gosnmp.Version3
		g.SecurityModel = gosnmp.UserSecurityModel
		g.ContextName = r.Options.ContextName
		level := strings.ToLower(r.Options.SecurityLevel)
		if level == "" {
			level = "authpriv"
		}
		sec := &gosnmp.UsmSecurityParameters{UserName: c.Get("username"), AuthenticationProtocol: gosnmp.NoAuth, PrivacyProtocol: gosnmp.NoPriv}
		switch level {
		case "noauthnopriv":
			if !r.Options.AllowInsecure {
				return nil, failure(Configuration, "invalid_configuration")
			}
			g.MsgFlags = gosnmp.NoAuthNoPriv
		case "authnopriv", "authpriv":
			if level == "authnopriv" && !r.Options.AllowInsecure {
				return nil, failure(Configuration, "invalid_configuration")
			}
			if c.Get("snmp_auth_password") == "" {
				return nil, failure(Configuration, "invalid_configuration")
			}
			auth := map[string]gosnmp.SnmpV3AuthProtocol{"": gosnmp.SHA256, "MD5": gosnmp.MD5, "SHA": gosnmp.SHA, "SHA1": gosnmp.SHA, "SHA224": gosnmp.SHA224, "SHA256": gosnmp.SHA256, "SHA384": gosnmp.SHA384, "SHA512": gosnmp.SHA512}
			var ok bool
			sec.AuthenticationProtocol, ok = auth[strings.ToUpper(strings.ReplaceAll(r.Options.AuthProtocol, "-", ""))]
			if !ok {
				return nil, failure(Configuration, "unsupported_authentication")
			}
			if sec.AuthenticationProtocol == gosnmp.MD5 && !r.Options.AllowInsecure {
				return nil, failure(Configuration, "invalid_configuration")
			}
			sec.AuthenticationPassphrase = c.Get("snmp_auth_password")
			g.MsgFlags = gosnmp.AuthNoPriv
			if level == "authpriv" {
				if c.Get("snmp_privacy_password") == "" {
					return nil, failure(Configuration, "invalid_configuration")
				}
				privacy := map[string]gosnmp.SnmpV3PrivProtocol{"": gosnmp.AES, "AES": gosnmp.AES, "AES128": gosnmp.AES, "AES192": gosnmp.AES192, "AES256": gosnmp.AES256, "AES192C": gosnmp.AES192C, "AES256C": gosnmp.AES256C, "DES": gosnmp.DES}
				sec.PrivacyProtocol, ok = privacy[strings.ToUpper(r.Options.PrivacyProtocol)]
				if !ok {
					return nil, failure(Configuration, "unsupported_authentication")
				}
				if sec.PrivacyProtocol == gosnmp.DES && !r.Options.AllowInsecure {
					return nil, failure(Configuration, "invalid_configuration")
				}
				sec.PrivacyPassphrase = c.Get("snmp_privacy_password")
				g.MsgFlags = gosnmp.AuthPriv
			}
		default:
			return nil, failure(Configuration, "invalid_configuration")
		}
		g.SecurityParameters = sec
	default:
		return nil, failure(Configuration, "invalid_configuration")
	}
	return g, Outcome{}
}

func checkSNMP(ctx context.Context, r Request, c Credential) Outcome {
	return checkSNMPBounded(ctx, r, c, DefaultConfig())
}

func checkSNMPBounded(ctx context.Context, r Request, c Credential, config Config) Outcome {
	if r.Options.Capability != "" && r.Options.Capability != "system" {
		return failure(Configuration, "invalid_configuration")
	}
	g, out := snmpClient(ctx, r, c)
	if g == nil {
		return out
	}
	if err := g.Connect(); err != nil {
		return hostNetworkFailure(err)
	}
	defer g.Conn.Close()
	stop := bindContext(ctx, g.Conn)
	defer stop()
	g.Conn = &hostDatagramConn{Conn: g.Conn, max: config.MaxResponseBytes}
	packet, err := g.Get([]string{".1.3.6.1.2.1.1.2.0"})
	if err != nil {
		if ctx.Err() != nil {
			return hostNetworkFailure(ctx.Err())
		}
		if errors.Is(err, gosnmp.ErrUnknownUsername) || errors.Is(err, gosnmp.ErrWrongDigest) || errors.Is(err, gosnmp.ErrDecryption) {
			return failure(Authentication, "authentication_failed")
		}
		if errors.Is(err, gosnmp.ErrUnknownSecurityLevel) {
			return failure(Configuration, "unsupported_authentication")
		}
		// Agents commonly silently discard bad communities; silence is inconclusive.
		if strings.Contains(err.Error(), "timeout") {
			return failure(Connectivity, "timeout")
		}
		return hostNetworkFailure(err)
	}
	if packet == nil {
		return failure(Authentication, "protocol_error")
	}
	if packet.Error == gosnmp.AuthorizationError || packet.Error == gosnmp.NoAccess {
		return failure(Authentication, "forbidden")
	}
	if packet.Error != gosnmp.NoError || len(packet.Variables) != 1 || packet.Variables[0].Type != gosnmp.ObjectIdentifier {
		return failure(Authentication, "protocol_error")
	}
	if g.Version == gosnmp.Version3 && g.MsgFlags == gosnmp.NoAuthNoPriv {
		return failure(Authentication, "public_endpoint")
	}
	return authorized()
}

type hostDatagramConn struct {
	net.Conn
	max int64
}

func (c *hostDatagramConn) Read(p []byte) (int, error) {
	if int64(len(p)) > c.max+1 {
		p = p[:c.max+1]
	}
	n, err := c.Conn.Read(p)
	if int64(n) > c.max {
		return 0, errHostResponseLimit
	}
	return n, err
}

func checkVSphere(ctx context.Context, r Request, c Credential, config Config) Outcome {
	if c.Get("username") == "" || c.Get("password") == "" {
		return failure(Configuration, "invalid_configuration")
	}
	if r.Options.AuthMethod != "" && r.Options.AuthMethod != "password" {
		return failure(Configuration, "unsupported_authentication")
	}
	if r.Options.Capability != "" && r.Options.Capability != "session" {
		return failure(Configuration, "invalid_configuration")
	}
	tc, err := tlsConfig(r, c)
	if err != nil {
		return failure(Configuration, "credentials_unavailable")
	}
	if tc == nil {
		return failure(Configuration, "invalid_configuration")
	}
	endpoint := r.Target
	if !strings.Contains(endpoint, "://") {
		endpoint = "https://" + address(r, 443)
	}
	u, err := url.Parse(endpoint)
	if err != nil || u.Scheme != "https" || u.User != nil || (u.Path != "" && u.Path != "/" && u.Path != "/sdk") {
		return failure(Configuration, "invalid_configuration")
	}
	u.Path = "/sdk"
	if r.Port != 0 {
		clone := r
		clone.Target = u.Hostname()
		u.Host = address(clone, 443)
	}
	client := vimsoap.NewClient(u, false)
	defer client.CloseIdleConnections()
	client.Timeout = 15 * time.Second
	client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	client.Transport = &hostBoundedHTTP{base: &http.Transport{TLSClientConfig: tc, ResponseHeaderTimeout: 10 * time.Second, MaxResponseHeaderBytes: 32768}, max: config.MaxResponseBytes}
	vim, err := vim25.NewClient(ctx, client)
	if err != nil {
		return vsphereFailure(err, false)
	}
	g := &govmomi.Client{Client: vim, SessionManager: session.NewManager(vim)}
	if err = g.Login(ctx, url.UserPassword(c.Get("username"), c.Get("password"))); err != nil {
		return vsphereFailure(err, false)
	}
	defer func() {
		cleanup, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		_ = g.Logout(cleanup)
	}()
	if r.Options.Capability == "" {
		return authenticated()
	}
	current, err := g.SessionManager.UserSession(ctx)
	if err != nil {
		return vsphereFailure(err, true)
	}
	if current == nil {
		o := failure(Authorization, "protocol_error")
		o.Authentication = Passed
		return o
	}
	return authorized()
}

func vsphereFailure(err error, loggedIn bool) Outcome {
	var fault interface{ Fault() types.BaseMethodFault }
	if errors.As(err, &fault) {
		switch fault.Fault().(type) {
		case *types.InvalidLogin, *types.NotAuthenticated:
			return failure(Authentication, "authentication_failed")
		case *types.NoPermission:
			if loggedIn {
				return failure(Authorization, "permission_denied")
			}
			return failure(Authentication, "forbidden")
		}
		o := failure(Authentication, "protocol_error")
		if loggedIn {
			o.Stage = Authorization
			o.Authentication = Passed
		}
		return o
	}
	o := hostNetworkFailure(err)
	if loggedIn {
		o.Authentication = Passed
	}
	return o
}

var errHostResponseLimit = errors.New("credential response limit")

type hostBoundedHTTP struct {
	base *http.Transport
	max  int64
}

func (t *hostBoundedHTTP) RoundTrip(r *http.Request) (*http.Response, error) {
	response, err := t.base.RoundTrip(r)
	if err == nil {
		response.Body = &hostBoundedBody{ReadCloser: response.Body, left: t.max}
	}
	return response, err
}
func (t *hostBoundedHTTP) CloseIdleConnections() { t.base.CloseIdleConnections() }

type hostBoundedBody struct {
	io.ReadCloser
	left int64
}

func (b *hostBoundedBody) Read(p []byte) (int, error) {
	if b.left < 0 {
		return 0, errHostResponseLimit
	}
	if int64(len(p)) > b.left+1 {
		p = p[:b.left+1]
	}
	n, err := b.ReadCloser.Read(p)
	b.left -= int64(n)
	if b.left < 0 {
		return n, errHostResponseLimit
	}
	return n, err
}

func hostNetworkFailure(err error) Outcome {
	if errors.Is(err, errHostResponseLimit) {
		return failure(Authentication, "response_limit")
	}
	return networkFailure(err)
}

// Inspect frame lengths before protocol libraries allocate their response buffers.
type hostPacketConn struct {
	net.Conn
	protocol        string
	left, remaining int64
	header          []byte
}

func (c *hostPacketConn) Read(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	if len(c.header) == 0 && c.remaining == 0 {
		if c.left <= 0 {
			return 0, errHostResponseLimit
		}
		if c.protocol == "smb" {
			header := make([]byte, 4)
			if _, err := io.ReadFull(c.Conn, header); err != nil {
				return 0, err
			}
			c.remaining = int64(binary.BigEndian.Uint32(header))
			c.header = header
		} else {
			header := make([]byte, 2)
			if _, err := io.ReadFull(c.Conn, header); err != nil {
				return 0, err
			}
			if header[0] != 0x30 {
				return 0, errHostResponseLimit
			}
			c.remaining = int64(header[1])
			if header[1]&0x80 != 0 {
				count := int(header[1] & 0x7f)
				if count == 0 || count > 4 {
					return 0, errHostResponseLimit
				}
				extra := make([]byte, count)
				if _, err := io.ReadFull(c.Conn, extra); err != nil {
					return 0, err
				}
				header = append(header, extra...)
				c.remaining = 0
				for _, b := range extra {
					c.remaining = c.remaining*256 + int64(b)
				}
			}
			c.header = header
		}
		size := int64(len(c.header)) + c.remaining
		if size > c.left {
			return 0, errHostResponseLimit
		}
		c.left -= size
	}
	if len(c.header) > 0 {
		n := copy(p, c.header)
		c.header = c.header[n:]
		return n, nil
	}
	if int64(len(p)) > c.remaining {
		p = p[:c.remaining]
	}
	n, err := c.Conn.Read(p)
	c.remaining -= int64(n)
	return n, err
}
