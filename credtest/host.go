package credtest

import (
	"bytes"
	"context"
	"crypto"
	"crypto/md5"
	"crypto/tls"
	"crypto/x509"
	"encoding/asn1"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"encoding/xml"
	"errors"
	"io"
	"mime"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"regexp"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
	"unicode/utf16"

	"github.com/bodgit/ntlmssp"
	ber "github.com/go-asn1-ber/asn1-ber"
	"github.com/go-ldap/ldap/v3"
	"github.com/gosnmp/gosnmp"
	"github.com/hirochachacha/go-smb2"
	"github.com/jcmturner/gokrb5/v8/asn1tools"
	"github.com/jcmturner/gokrb5/v8/client"
	"github.com/jcmturner/gokrb5/v8/config"
	krbcrypto "github.com/jcmturner/gokrb5/v8/crypto"
	"github.com/jcmturner/gokrb5/v8/crypto/etype"
	"github.com/jcmturner/gokrb5/v8/iana/chksumtype"
	"github.com/jcmturner/gokrb5/v8/iana/etypeID"
	"github.com/jcmturner/gokrb5/v8/iana/flags"
	"github.com/jcmturner/gokrb5/v8/iana/keyusage"
	krbmessages "github.com/jcmturner/gokrb5/v8/messages"
	"github.com/jcmturner/gokrb5/v8/spnego"
	krbtypes "github.com/jcmturner/gokrb5/v8/types"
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
	return map[Kind]Probe{SSH: ProbeFunc(func(ctx context.Context, r Request, c Credential) Outcome { return checkSSH(ctx, r, c, config) }), WinRM: ProbeFunc(func(ctx context.Context, r Request, c Credential) Outcome { return checkWinRM(ctx, r, c, config) }), WMI: ProbeFunc(checkWMI), SMB: ProbeFunc(func(ctx context.Context, r Request, c Credential) Outcome { return checkSMB(ctx, r, c, config) }), SNMP: ProbeFunc(func(ctx context.Context, r Request, c Credential) Outcome { return checkSNMPBounded(ctx, r, c, config) }), LDAP: ProbeFunc(func(ctx context.Context, r Request, c Credential) Outcome { return checkLDAP(ctx, r, c, config) }), VSphere: ProbeFunc(func(ctx context.Context, r Request, c Credential) Outcome { return checkVSphere(ctx, r, c, config) }), ESXi: ProbeFunc(func(ctx context.Context, r Request, c Credential) Outcome { return checkVSphere(ctx, r, c, config) }), VCenter: ProbeFunc(func(ctx context.Context, r Request, c Credential) Outcome { return checkVSphere(ctx, r, c, config) })}
}

var (
	errSSHMethodNotOffered = errors.New("ssh: sign-in method not offered")
	errSSHRejected         = errors.New("ssh: credential rejected")
	errSSHExtraStep        = errors.New("ssh: additional sign-in step required")
)

func checkSSH(ctx context.Context, r Request, c Credential, config Config) Outcome {
	insecureHost := c.Get("known_hosts_file") == ""
	if c.Get("username") == "" || (insecureHost && !r.Options.AllowInsecure) {
		return failure(Configuration, "invalid_configuration")
	}
	if r.Options.Capability != "" && r.Options.Capability != "host" {
		return failure(Configuration, "invalid_configuration")
	}
	var verify ssh.HostKeyCallback = ssh.InsecureIgnoreHostKey()
	if !insecureHost {
		if _, err := credentialFile(c.Get("known_hosts_file")); err != nil {
			return failure(Configuration, "credentials_unavailable")
		}
		var err error
		if verify, err = knownhosts.New(c.Get("known_hosts_file")); err != nil {
			return failure(Configuration, "credentials_unavailable")
		}
	}
	method := r.Options.AuthMethod
	if method == "" {
		if c.Get("private_key") != "" {
			method = "private_key"
		} else {
			method = "password"
		}
	}
	state := &sshAttempt{}
	switch method {
	case "password":
		if c.Get("password") == "" {
			return failure(Configuration, "invalid_configuration")
		}
		password := c.Get("password")
		passwordAuth := ssh.PasswordCallback(func() (string, error) { state.sent = true; return password, nil })
		// PAM servers take the password by keyboard-interactive; any further
		// prompt (e.g. an OTP) is an extra step that is not answered.
		keyboard := ssh.KeyboardInteractive(func(_, _ string, questions []string, echos []bool) ([]string, error) {
			if len(questions) == 0 {
				return nil, nil
			}
			if state.answered || len(questions) != 1 || echos[0] {
				state.extraStep = true
				return nil, errSSHExtraStep
			}
			state.answered, state.sent = true, true
			return []string{password}, nil
		})
		methods := map[string]ssh.AuthMethod{"password": passwordAuth, "keyboard-interactive": keyboard}
		return sshSignIn(ctx, r, c, config, verify, insecureHost, methods, []string{"password", "keyboard-interactive"}, state)
	case "private_key", "publickey":
		key := strings.TrimSpace(strings.ReplaceAll(c.Get("private_key"), "\r\n", "\n"))
		if key == "" {
			return failure(Configuration, "invalid_configuration")
		}
		var signer ssh.Signer
		var err error
		if c.Get("private_key_passphrase") != "" {
			signer, err = ssh.ParsePrivateKeyWithPassphrase([]byte(key), []byte(c.Get("private_key_passphrase")))
		} else {
			signer, err = ssh.ParsePrivateKey([]byte(key))
		}
		if err != nil {
			var missing *ssh.PassphraseMissingError
			switch {
			case errors.As(err, &missing):
				return failure(Configuration, "key_passphrase_required")
			case errors.Is(err, x509.IncorrectPasswordError):
				return failure(Configuration, "key_passphrase_incorrect")
			}
			return failure(Configuration, "key_invalid")
		}
		keyAuth := ssh.PublicKeysCallback(func() ([]ssh.Signer, error) { state.sent = true; return []ssh.Signer{signer}, nil })
		return sshSignIn(ctx, r, c, config, verify, insecureHost, map[string]ssh.AuthMethod{"publickey": keyAuth}, []string{"publickey"}, state)
	default:
		return failure(Configuration, "unsupported_authentication")
	}
}

type sshAttempt struct{ sent, answered, extraStep bool }

// sshSignIn offers the credential once, so a wrong password costs one attempt.
func sshSignIn(ctx context.Context, r Request, c Credential, config Config, verify ssh.HostKeyCallback, insecureHost bool, methods map[string]ssh.AuthMethod, names []string, state *sshAttempt) Outcome {
	conn, err := (&net.Dialer{}).DialContext(ctx, "tcp", address(r, 22))
	if err != nil {
		return connectFailure(err)
	}
	defer conn.Close()
	stop := bindContext(ctx, conn)
	defer stop()
	trustFailed := false
	fingerprint := ""
	var offered []string
	settings := &ssh.ClientConfig{
		User: c.Get("username"),
		HostKeyCallback: func(host string, remote net.Addr, key ssh.PublicKey) error {
			fingerprint = ssh.FingerprintSHA256(key)
			e := verify(host, remote, key)
			trustFailed = e != nil
			return e
		},
		AuthCallback: func(a *ssh.ClientAuthContext) (ssh.AuthMethod, error) {
			offered = a.AllowedMethods
			if state.extraStep || len(a.PartialSuccessMethods) > 0 {
				state.extraStep = true
				return nil, errSSHExtraStep
			}
			if state.sent {
				return nil, errSSHRejected
			}
			for _, name := range names {
				if slices.Contains(a.AllowedMethods, name) {
					return methods[name], nil
				}
			}
			return nil, errSSHMethodNotOffered
		},
	}
	if insecureHost {
		// Legacy algorithms for older network devices; modern ones stay first.
		modern, legacy := ssh.SupportedAlgorithms(), ssh.InsecureAlgorithms()
		settings.KeyExchanges = append(modern.KeyExchanges, legacy.KeyExchanges...)
		settings.Ciphers = append(modern.Ciphers, legacy.Ciphers...)
		settings.MACs = append(modern.MACs, legacy.MACs...)
		settings.HostKeyAlgorithms = append(modern.HostKeys, legacy.HostKeys...)
	}
	clientConn, chans, reqs, err := ssh.NewClientConn(conn, address(r, 22), settings)
	if err != nil {
		var negotiation *ssh.AlgorithmNegotiationError
		switch {
		case trustFailed:
			return failure(Trust, "trust_failed").with("host_key", fingerprint)
		case state.extraStep || errors.Is(err, errSSHExtraStep):
			return failure(Authentication, "additional_verification").with("host_key", fingerprint)
		case errors.Is(err, errSSHMethodNotOffered):
			return failure(Authentication, "method_not_offered").with("offered_methods", strings.Join(offered, ",")).with("host_key", fingerprint)
		case errors.Is(err, errSSHRejected) || (state.sent && strings.Contains(err.Error(), "unable to authenticate")):
			return failure(Authentication, "authentication_failed").with("host_key", fingerprint)
		case errors.As(err, &negotiation):
			return failure(Connectivity, "unsupported_algorithm").with("algorithm", negotiation.What).with("server_algorithms", strings.Join(negotiation.RequestedAlgorithms, ","))
		}
		if ctx.Err() != nil {
			return hostNetworkFailure(ctx.Err())
		}
		return hostNetworkFailure(err).with("host_key", fingerprint)
	}
	client := ssh.NewClient(clientConn, chans, reqs)
	defer client.Close()
	if !state.sent {
		return failure(Authentication, "public_endpoint").with("host_key", fingerprint)
	}
	if r.Options.Capability == "" {
		return authenticated().with("host_key", fingerprint)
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

const (
	soapContentType  = "application/soap+xml;charset=UTF-8"
	sealedProtocol   = "application/HTTP-SPNEGO-session-encrypted"
	sealedBoundary   = "--Encrypted Boundary"
	sealedDataHeader = "\tContent-Type: application/octet-stream\r\n"
)

func sealedContentType(protocol string) string {
	return `multipart/encrypted;protocol="` + protocol + `";boundary="Encrypted Boundary"`
}

var errWinRMRejected = errors.New("winrm: request not accepted")

// hostWinRM signs in once, as Windows Negotiate does (Kerberos, else NTLM),
// and keeps the connection the sign-in is bound to. Over HTTP every SOAP body
// is sealed with the session (MS-WSMV).
type hostWinRM struct {
	mu         sync.Mutex
	ctx        context.Context
	url        string
	user       string
	password   string
	client     *http.Client
	max        int64
	tls        bool
	allowBasic bool
	scheme     string // kerberos, ntlm or basic once signed in
	ntlm       *ntlmssp.Client
	krbPlan    *kerberosPlan
	krbSession *kerberosSession
	protocol   string // MS-WSMV protocol of sealed messages
	krbNote    string // why Kerberos was not used
	dials      atomic.Int32
	dialErr    firstError
	last       Outcome
	accepted   bool
	reply200   string
}

func (w *hostWinRM) Transport(*winrm.Endpoint) error { return nil }

func (w *hostWinRM) Post(_ *winrm.Client, message *soap.SoapMessage) (string, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	body := []byte(message.String())
	if w.scheme == "" {
		response, err := w.signIn(body)
		if err != nil || response != nil {
			return w.reply(response, err)
		}
	}
	if w.scheme == "" {
		w.last = failure(Authentication, "protocol_error")
		return "", errWinRMRejected
	}
	switch {
	case w.scheme == "basic":
		return w.reply(w.send(body, soapContentType, w.basic()))
	case w.tls:
		return w.reply(w.send(body, soapContentType, ""))
	default:
		return w.sealedPost(body)
	}
}

// signIn returns the final leg's response over HTTPS; nil over HTTP, where the
// caller then sends the body sealed.
func (w *hostWinRM) signIn(body []byte) (*http.Response, error) {
	if w.krbPlan != nil {
		if response, done, err := w.kerberosSignIn(body); done {
			return response, err
		}
	}
	return w.ntlmSignIn(body)
}

// kerberosSignIn reports done=false when Kerberos was unusable without a
// verdict, so NTLM is tried. A password rejected by the domain is not retried
// with NTLM, which would count a second failed sign-in.
func (w *hostWinRM) kerberosSignIn(body []byte) (response *http.Response, done bool, err error) {
	response, err = w.send(nil, soapContentType, "")
	if err != nil {
		return nil, true, err
	}
	_, _, offered := winrmChallenge(response.Header)
	switch response.StatusCode {
	case http.StatusOK:
		drain(response)
		w.last = failure(Authentication, "public_endpoint")
		return nil, true, errWinRMRejected
	case http.StatusUnauthorized:
	default:
		return response, true, nil // reply() classifies the service
	}
	var applicationData []byte
	if bindings := channelBindings(response); w.tls && bindings != nil {
		applicationData = bindings.ApplicationData
	}
	drain(response)
	// Kerberos rides only inside Negotiate, as Windows (SSPI/WinHTTP) sends it;
	// the bare "Kerberos" scheme is not used.
	if !strings.Contains(","+offered+",", ",negotiate,") {
		w.krbNote = "the listener does not offer Negotiate"
		return nil, false, nil
	}
	result := w.krbPlan.acquire(w.ctx, !w.tls)
	switch {
	case result.verdict != nil:
		w.last = *result.verdict
		return nil, true, errWinRMRejected
	case w.ctx.Err() != nil:
		w.last = hostNetworkFailure(w.ctx.Err())
		return nil, true, w.ctx.Err()
	case result.session == nil:
		w.krbNote = result.fallback
		return nil, false, nil
	}
	session := result.session
	token, err := session.token(applicationData)
	if err != nil {
		w.krbNote = "the Kerberos request could not be built"
		return nil, false, nil
	}
	leg := []byte(nil)
	if w.tls {
		leg = body
	}
	response, err = w.send(leg, soapContentType, "Negotiate "+base64.StdEncoding.EncodeToString(token))
	if err != nil {
		return nil, true, err
	}
	if response.StatusCode == http.StatusUnauthorized {
		// The domain accepted the password but the listener refused the ticket.
		drain(response)
		w.krbNote = "the WinRM host did not accept the Kerberos ticket for HTTP/" + w.krbPlan.host
		return nil, false, nil
	}
	if err := session.accept(response.Header); err != nil && (!w.tls || response.Header.Get("WWW-Authenticate") != "") {
		drain(response)
		w.last = failure(Authentication, "protocol_error").with("reason", "Kerberos mutual authentication failed: "+err.Error()).with("auth_scheme", "kerberos")
		return nil, true, errWinRMRejected
	}
	w.scheme, w.krbSession, w.protocol = "kerberos", session, sealedProtocol
	if w.tls || response.StatusCode != http.StatusOK {
		return response, true, nil
	}
	drain(response)
	return nil, true, nil
}

func (w *hostWinRM) ntlmSignIn(body []byte) (*http.Response, error) {
	user, domain := w.user, ""
	if i := strings.IndexByte(user, '\\'); i >= 0 {
		domain, user = user[:i], user[i+1:]
	}
	client, err := ntlmssp.NewClient(ntlmssp.SetUserInfo(user, w.password), ntlmssp.SetDomain(domain), ntlmssp.SetVersion(ntlmssp.DefaultVersion()))
	if err != nil {
		w.last = failure(Configuration, "invalid_configuration")
		return nil, err
	}
	negotiate, err := client.Authenticate(nil, nil)
	if err != nil {
		w.last = failure(Configuration, "invalid_configuration")
		return nil, err
	}
	response, err := w.send(nil, soapContentType, "Negotiate "+base64.StdEncoding.EncodeToString(negotiate))
	if err != nil {
		return nil, err
	}
	scheme, challenge, offered := winrmChallenge(response.Header)
	switch {
	case response.StatusCode == http.StatusOK:
		drain(response)
		w.last = failure(Authentication, "public_endpoint")
		return nil, errWinRMRejected
	case response.StatusCode != http.StatusUnauthorized:
		return response, nil // reply() classifies the service
	case challenge == nil && w.allowBasic && strings.Contains(offered, "basic"):
		drain(response)
		w.scheme = "basic"
		return w.send(body, soapContentType, w.basic())
	case challenge == nil:
		drain(response)
		w.last = failure(Authentication, "method_not_offered").with("offered_methods", offered)
		return nil, errWinRMRejected
	}
	var bindings *ntlmssp.ChannelBindings
	if w.tls {
		bindings = channelBindings(response)
	}
	drain(response)
	authenticate, err := client.Authenticate(challenge, bindings)
	if err != nil {
		w.last = failure(Authentication, "protocol_error")
		return nil, err
	}
	leg := []byte(nil)
	if w.tls {
		leg = body
	}
	dials := w.dials.Load()
	response, err = w.send(leg, soapContentType, scheme+" "+base64.StdEncoding.EncodeToString(authenticate))
	if err != nil {
		return nil, err
	}
	if w.dials.Load() != dials {
		// NTLM is bound to one connection; a reconnect voids the verdict.
		drain(response)
		w.last = failure(Authentication, "protocol_error").with("reason", "connection closed during sign-in")
		return nil, errWinRMRejected
	}
	if response.StatusCode == http.StatusUnauthorized {
		drain(response)
		w.last = failure(Authentication, "authentication_failed").with("http_status", "401")
		return nil, errWinRMRejected
	}
	w.scheme, w.ntlm, w.protocol = "ntlm", client, sealedProtocol
	if w.tls || response.StatusCode != http.StatusOK {
		return response, nil
	}
	drain(response)
	return nil, nil
}

func (w *hostWinRM) sealedPost(body []byte) (string, error) {
	var signature, sealed []byte
	var err error
	if w.krbSession != nil {
		signature, sealed, err = w.krbSession.wrap(body)
	} else if session := w.ntlm.SecuritySession(); session != nil {
		sealed, signature, err = session.Wrap(body)
	} else {
		w.last = failure(Authentication, "protocol_error").with("reason", "NTLM session keys unavailable for message encryption")
		return "", errWinRMRejected
	}
	if err != nil {
		return "", err
	}
	dials := w.dials.Load()
	response, err := w.send(sealedFrame(w.protocol, signature, sealed), sealedContentType(w.protocol), "")
	if err == nil && w.dials.Load() != dials {
		drain(response)
		w.last = failure(Authentication, "protocol_error").with("reason", "connection closed after sign-in")
		return "", errWinRMRejected
	}
	return w.reply(response, err)
}

func (w *hostWinRM) reply(response *http.Response, err error) (string, error) {
	if err != nil {
		return "", err
	}
	defer response.Body.Close()
	data, err := io.ReadAll(io.LimitReader(response.Body, w.max+1))
	if err != nil {
		w.last = hostNetworkFailure(err)
		return "", err
	}
	if int64(len(data)) > w.max {
		w.last = failure(Authentication, "response_limit")
		return "", errHostResponseLimit
	}
	if (w.ntlm != nil || w.krbSession != nil) && !w.tls && isSealed(response.Header.Get("Content-Type")) {
		if data, err = w.unseal(data); err != nil {
			w.last = failure(Authentication, "protocol_error").with("reason", "encrypted response could not be verified")
			return "", err
		}
	}
	status := response.StatusCode
	switch {
	case status == http.StatusOK && w.scheme != "":
		w.accepted, w.reply200 = true, string(data)
		return string(data), nil
	case status == http.StatusUnauthorized && !w.accepted:
		w.last = failure(Authentication, "authentication_failed").with("http_status", "401")
	case status == http.StatusUnauthorized:
		w.last = failure(Authorization, "protocol_error").with("reason", "signed-in connection was not kept")
		w.last.Authentication = Passed
	case status == http.StatusForbidden && w.accepted:
		w.last = failure(Authorization, "permission_denied").with("http_status", "403")
	case status == http.StatusForbidden:
		w.last = failure(Authentication, "forbidden").with("http_status", "403")
	case w.scheme != "" && isWSManFault(response, data):
		fault := parseWSManFault(data)
		code := "protocol_error"
		if fault.accessDenied {
			code = "permission_denied"
		}
		o := failure(Authorization, code)
		o.Authentication = Passed
		w.last = o.with("http_status", strconv.Itoa(status)).with("fault", fault.message)
	default:
		w.last = failure(Connectivity, "unexpected_service").with("http_status", strconv.Itoa(status))
	}
	return "", errWinRMRejected
}

func (w *hostWinRM) unseal(data []byte) ([]byte, error) {
	signature, sealed, err := sealedParts(data)
	if err != nil {
		return nil, err
	}
	if w.krbSession != nil {
		return w.krbSession.unwrap(signature, sealed)
	}
	return w.ntlm.SecuritySession().Unwrap(sealed, signature)
}

// sealedFrame lays out one MS-WSMV encrypted message (MS-WSMV 2.2.9.1.1.1).
func sealedFrame(protocol string, signature, sealed []byte) []byte {
	var b bytes.Buffer
	b.WriteString(sealedBoundary + "\r\n\tContent-Type: " + protocol + "\r\n")
	b.WriteString("\tOriginalContent: type=" + soapContentType + ";Length=" + strconv.Itoa(len(sealed)) + "\r\n")
	b.WriteString(sealedBoundary + "\r\n" + sealedDataHeader)
	binary.Write(&b, binary.LittleEndian, uint32(len(signature)))
	b.Write(signature)
	b.Write(sealed)
	b.WriteString(sealedBoundary + "--\r\n")
	return b.Bytes()
}

func sealedParts(data []byte) (signature, sealed []byte, err error) {
	malformed := errors.New("malformed encrypted response")
	header := bytes.Index(data, []byte(sealedDataHeader))
	lengthAt := bytes.Index(data, []byte(";Length="))
	if header < 0 || lengthAt < 0 || lengthAt > header {
		return nil, nil, malformed
	}
	digits := data[lengthAt+len(";Length="):]
	if end := bytes.IndexByte(digits, '\r'); end >= 0 {
		digits = digits[:end]
	}
	length, err := strconv.Atoi(string(bytes.TrimSpace(digits)))
	start := header + len(sealedDataHeader)
	if err != nil || length < 0 || len(data) < start+4 {
		return nil, nil, malformed
	}
	n := int(binary.LittleEndian.Uint32(data[start:]))
	if n < 16 || n > 1024 || start+4+n+length > len(data) {
		return nil, nil, malformed
	}
	return data[start+4 : start+4+n], data[start+4+n : start+4+n+length], nil
}

func (w *hostWinRM) send(body []byte, contentType, authorization string) (*http.Response, error) {
	request, err := http.NewRequestWithContext(w.ctx, http.MethodPost, w.url, bytes.NewReader(body))
	if err != nil {
		w.last = failure(Configuration, "invalid_configuration")
		return nil, err
	}
	request.Header.Set("Content-Type", contentType)
	if authorization != "" {
		request.Header.Set("Authorization", authorization)
	}
	response, err := w.client.Do(request)
	if err != nil {
		if dialErr := w.dialErr.get(); dialErr != nil {
			w.last = connectFailure(dialErr)
		} else {
			w.last = hostNetworkFailure(err)
		}
		return nil, err
	}
	return response, nil
}

func (w *hostWinRM) basic() string {
	return "Basic " + base64.StdEncoding.EncodeToString([]byte(w.user+":"+w.password))
}

// winrmChallenge returns the NTLM challenge, if any, and the offered schemes.
func winrmChallenge(header http.Header) (scheme string, challenge []byte, offered string) {
	var names []string
	for _, value := range header.Values("WWW-Authenticate") {
		for _, part := range strings.Split(value, ",") {
			fields := strings.Fields(part)
			if len(fields) == 0 {
				continue
			}
			name := strings.ToLower(fields[0])
			names = append(names, name)
			if (name == "negotiate" || name == "ntlm") && len(fields) > 1 && challenge == nil {
				if token, err := base64.StdEncoding.DecodeString(fields[1]); err == nil && len(token) > 0 {
					scheme, challenge = fields[0], token
				}
			}
		}
	}
	return scheme, challenge, strings.Join(names, ",")
}

func isSealed(contentType string) bool {
	media, params, err := mime.ParseMediaType(contentType)
	return err == nil && media == "multipart/encrypted" &&
		strings.EqualFold(params["protocol"], sealedProtocol)
}

func isWSManFault(response *http.Response, data []byte) bool {
	return strings.HasPrefix(response.Header.Get("Content-Type"), "application/soap+xml") ||
		bytes.Contains(data, []byte("http://www.w3.org/2003/05/soap-envelope"))
}

type wsmanFault struct {
	message      string
	accessDenied bool
}

func parseWSManFault(data []byte) wsmanFault {
	var fault wsmanFault
	decoder := xml.NewDecoder(bytes.NewReader(data))
	var path []string
	for {
		token, err := decoder.Token()
		if err != nil {
			break
		}
		switch t := token.(type) {
		case xml.StartElement:
			path = append(path, t.Name.Local)
		case xml.EndElement:
			if len(path) > 0 {
				path = path[:len(path)-1]
			}
		case xml.CharData:
			text := strings.TrimSpace(string(t))
			if text == "" || len(path) == 0 {
				continue
			}
			switch path[len(path)-1] {
			case "Value":
				if strings.HasSuffix(text, "AccessDenied") {
					fault.accessDenied = true
				}
			case "Message", "Text":
				if fault.message == "" || path[len(path)-1] == "Message" {
					fault.message = text
				}
			}
		}
	}
	if strings.Contains(fault.message, "Access is denied") {
		fault.accessDenied = true
	}
	return fault
}

// channelBindings is the RFC 5929 tls-server-end-point binding, or nil without TLS.
func channelBindings(response *http.Response) *ntlmssp.ChannelBindings {
	if response.TLS == nil || len(response.TLS.PeerCertificates) == 0 {
		return nil
	}
	cert := response.TLS.PeerCertificates[0]
	h := crypto.SHA256
	switch cert.SignatureAlgorithm {
	case x509.SHA384WithRSA, x509.ECDSAWithSHA384, x509.SHA384WithRSAPSS:
		h = crypto.SHA384
	case x509.SHA512WithRSA, x509.ECDSAWithSHA512, x509.SHA512WithRSAPSS:
		h = crypto.SHA512
	}
	digest := h.New()
	digest.Write(cert.Raw)
	return &ntlmssp.ChannelBindings{ApplicationData: append([]byte(ntlmssp.TLSServerEndPoint+":"), digest.Sum(nil)...)}
}

func drain(response *http.Response) {
	_, _ = io.Copy(io.Discard, io.LimitReader(response.Body, 64<<10))
	_ = response.Body.Close()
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
	username := c.Get("username")
	if r.Options.Domain != "" && !strings.ContainsAny(username, "\\@") {
		username = r.Options.Domain + "\\" + username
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
	secure := tc != nil
	scheme, defaultPort := "https", 5986
	if !secure {
		scheme, defaultPort = "http", 5985
	}
	host := r.Target
	if strings.Contains(host, "://") {
		u, e := url.Parse(host)
		if e != nil || u.Scheme != scheme || (u.Path != "" && u.Path != "/wsman") || (r.Port == 0 && u.Port() != "") {
			return failure(Configuration, "invalid_configuration")
		}
		host = u.Hostname()
	}
	target := r
	target.Target = host
	if target.Port == 0 {
		target.Port = defaultPort
	}
	w := &hostWinRM{ctx: ctx, url: scheme + "://" + address(target, defaultPort) + "/wsman", user: username, password: c.Get("password"), max: config.MaxResponseBytes, tls: secure, allowBasic: r.Options.AllowInsecure}
	if r.Options.AuthMethod == "" {
		w.krbPlan = planKerberos(username, c.Get("password"), host)
	}
	dialer := &net.Dialer{}
	tr := &http.Transport{
		Proxy:           nil, // a proxy would split the connection NTLM is bound to
		TLSClientConfig: tc,
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			w.dials.Add(1)
			conn, e := dialer.DialContext(ctx, network, addr)
			if e != nil {
				w.dialErr.set(e)
			}
			return conn, e
		},
		MaxConnsPerHost:        1,
		MaxIdleConnsPerHost:    1,
		MaxResponseHeaderBytes: 32768,
		TLSNextProto:           map[string]func(string, *tls.Conn) http.RoundTripper{}, // HTTP/1.1 only
	}
	defer tr.CloseIdleConnections()
	w.client = &http.Client{Transport: tr, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	params := winrm.NewParameters("PT60S", "en-US", 153600)
	params.TransportDecorator = func() winrm.Transporter { return w }
	client, err := winrm.NewClientWithParameters(winrm.NewEndpoint(host, target.Port, secure, false, nil, nil, nil, 0), username, c.Get("password"), params)
	if err != nil {
		return failure(Configuration, "invalid_configuration")
	}
	if capability == "" {
		shell, err := client.CreateShell()
		if err == nil {
			if id, _ := winrm.ParseOpenShellResponse(w.reply200); id == "" {
				o := failure(Authorization, "protocol_error").with("reason", "no ShellId in the reply")
				o.Authentication = Passed
				return o
			}
			o := authenticated().with("auth_scheme", w.scheme).with("transport", scheme).with("kerberos_fallback", w.krbNote)
			if shell.Close() != nil {
				o = o.with("shell_deleted", "false")
			}
			return o
		}
		return w.outcome(ctx)
	}
	runCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	w.ctx = runCtx
	output := &hostOutput{max: config.MaxResponseBytes, cancel: cancel}
	// Distinct exit code preserves a successful identity query when a read is denied.
	script := `$ErrorActionPreference='Stop'; $ProgressPreference='SilentlyContinue'; try { [void][Security.Principal.WindowsIdentity]::GetCurrent().User.Value } catch { exit 41 }; `
	script += `try { ` + capability + ` } catch { if($_.Exception -is [UnauthorizedAccessException] -or (([long]$_.Exception.HResult -band 0xffffffffL) -eq 0x80070005L) -or $_.CategoryInfo.Category -eq 'PermissionDenied'){exit 42}; exit 43 }; `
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
			return authorized()
		case 42:
			return failure(Authorization, "permission_denied")
		case 43:
			o := failure(Authorization, "protocol_error")
			o.Authentication = Passed
			return o
		}
	}
	return w.outcome(ctx)
}

func (w *hostWinRM) outcome(ctx context.Context) Outcome {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.last.Code != "" {
		return w.last.with("kerberos_fallback", w.krbNote)
	}
	if ctx.Err() != nil {
		return hostNetworkFailure(ctx.Err())
	}
	o := failure(Authentication, "protocol_error")
	if w.accepted {
		o = failure(Authorization, "protocol_error")
		o.Authentication = Passed
	}
	return o
}

// kerberosKDCs names KDCs per realm instead of DNS SRV records; tests only.
var kerberosKDCs map[string][]string

var krb5OID = asn1.ObjectIdentifier{1, 2, 840, 113554, 1, 2, 2}

type kerberosPlan struct {
	user, realm, password, host string
	confident                   bool // a guessed realm's rejection is not a verdict
}

// planKerberos returns nil for local accounts and IP targets, as Windows does.
func planKerberos(username, password, host string) *kerberosPlan {
	if net.ParseIP(host) != nil || host == "" {
		return nil
	}
	p := &kerberosPlan{password: password, host: strings.ToLower(strings.TrimSuffix(host, "."))}
	domain := ""
	switch {
	case strings.Contains(username, "@"):
		i := strings.LastIndexByte(username, '@')
		p.user, domain = username[:i], username[i+1:]
	case strings.Contains(username, `\`):
		i := strings.IndexByte(username, '\\')
		domain, p.user = username[:i], username[i+1:]
	default:
		return nil
	}
	if p.user == "" || domain == "" || domain == "." {
		return nil
	}
	if strings.Contains(domain, ".") {
		p.realm, p.confident = strings.ToUpper(domain), true
	} else if dot := strings.IndexByte(p.host, '.'); dot > 0 {
		if strings.EqualFold(p.host[:dot], domain) {
			return nil // DOMAIN\user against the host itself: a local account
		}
		suffix := p.host[dot+1:]
		p.realm = strings.ToUpper(suffix)
		p.confident = strings.EqualFold(strings.SplitN(suffix, ".", 2)[0], domain)
	}
	if cfg := systemKerberosConfig(); cfg != nil && !strings.Contains(domain, ".") {
		if realm := cfg.ResolveRealm(p.host); realm != "" {
			p.realm, p.confident = realm, true
		}
	}
	if p.realm == "" {
		return nil
	}
	return p
}

func systemKerberosConfig() *config.Config {
	path := os.Getenv("KRB5_CONFIG")
	if path == "" && runtime.GOOS != "windows" {
		path = "/etc/krb5.conf"
	}
	if path == "" {
		return nil
	}
	cfg, err := config.Load(path)
	var unsupported config.UnsupportedDirective
	if err != nil && !errors.As(err, &unsupported) {
		return nil
	}
	return cfg
}

func (p *kerberosPlan) config(sealing bool) *config.Config {
	cfg := systemKerberosConfig()
	if cfg == nil {
		cfg = config.New()
	}
	d := &cfg.LibDefaults
	d.DefaultRealm = p.realm
	d.DNSLookupKDC = true
	d.UDPPreferenceLimit = 1
	d.NoAddresses = true
	d.DefaultTktEnctypeIDs = []int32{etypeID.AES256_CTS_HMAC_SHA1_96, etypeID.AES128_CTS_HMAC_SHA1_96, etypeID.RC4_HMAC}
	d.DefaultTGSEnctypeIDs = d.DefaultTktEnctypeIDs
	if sealing {
		// Sealed WinRM messages need an RFC 4121 (AES) session key.
		d.DefaultTGSEnctypeIDs = []int32{etypeID.AES256_CTS_HMAC_SHA1_96, etypeID.AES128_CTS_HMAC_SHA1_96}
	}
	d.PermittedEnctypeIDs = d.DefaultTktEnctypeIDs
	if kdcs := kerberosKDCs[p.realm]; len(kdcs) > 0 {
		cfg.Realms = append(cfg.Realms, config.Realm{Realm: p.realm, KDC: kdcs})
	}
	return cfg
}

type kerberosResult struct {
	session  *kerberosSession
	verdict  *Outcome
	fallback string
}

var kdcErrorName = regexp.MustCompile(`K(DC|RB)_(ERR|AP_ERR)_[A-Z_]+`)

// acquire runs the exchange aside, as gokrb5 has no context support, leaving
// half the time for an NTLM fallback.
func (p *kerberosPlan) acquire(ctx context.Context, sealing bool) kerberosResult {
	budget := 10 * time.Second
	if deadline, ok := ctx.Deadline(); ok {
		budget = min(budget, time.Until(deadline)/2)
	}
	ctx, cancel := context.WithTimeout(ctx, budget)
	defer cancel()
	done := make(chan kerberosResult, 1)
	go func() {
		done <- recovered(kerberosResult{fallback: "the Kerberos exchange failed internally"}, func() kerberosResult { return p.exchange(sealing) })
	}()
	select {
	case r := <-done:
		return r
	case <-ctx.Done():
		return kerberosResult{fallback: "no answer from a domain controller (KDC) for " + p.realm}
	}
}

func (p *kerberosPlan) exchange(sealing bool) kerberosResult {
	cl := client.NewWithPassword(p.user, p.realm, p.password, p.config(sealing), client.DisablePAFXFAST(true))
	defer cl.Destroy()
	if err := cl.Login(); err != nil {
		name := kdcErrorName.FindString(err.Error())
		reject := func(o Outcome) kerberosResult {
			o = o.with("auth_scheme", "kerberos").with("kdc_error", name).with("realm", p.realm)
			return kerberosResult{verdict: &o}
		}
		switch {
		case name == "KDC_ERR_PREAUTH_FAILED" || strings.Contains(err.Error(), "client password/keytab incorrect"):
			if name == "" {
				name = "KRB_AP_ERR_BAD_INTEGRITY"
			}
			if p.confident {
				return reject(failure(Authentication, "authentication_failed"))
			}
		case name == "KDC_ERR_C_PRINCIPAL_UNKNOWN" && p.confident:
			return reject(failure(Authentication, "authentication_failed").with("reason", "unknown user"))
		case name == "KDC_ERR_CLIENT_REVOKED" && p.confident:
			return reject(failure(Authentication, "authentication_failed").with("reason", "account disabled, locked out or outside its logon hours"))
		case name == "KDC_ERR_KEY_EXPIRED" && p.confident:
			return reject(failure(Authentication, "authentication_failed").with("reason", "password expired"))
		}
		if name == "" {
			name = "no domain controller (KDC) reachable for " + p.realm
		}
		return kerberosResult{fallback: name}
	}
	spn := "HTTP/" + p.host
	ticket, key, err := cl.GetServiceTicket(spn)
	if err != nil {
		reason := kdcErrorName.FindString(err.Error())
		if reason == "" {
			reason = "no service ticket"
		}
		return kerberosResult{fallback: reason + " for " + spn}
	}
	if sealing && !wrapEtype(key.KeyType) {
		return kerberosResult{fallback: "the service ticket's key type cannot seal messages"}
	}
	return kerberosResult{session: &kerberosSession{ticket: ticket, key: key, cname: cl.Credentials.CName(), crealm: cl.Credentials.Domain()}}
}

type kerberosSession struct {
	ticket        krbmessages.Ticket
	key           krbtypes.EncryptionKey // session key, then the acceptor subkey
	cname         krbtypes.PrincipalName
	crealm        string
	ctime         time.Time
	cusec         int
	acceptorKey   bool
	sendSeq       uint64
	mutualChecked bool
}

// GSS context flags: mutual, sequence, confidentiality, integrity.
const gssFlags = 0x02 | 0x08 | 0x10 | 0x20

// token returns a GSS AP-REQ carrying the TLS channel binding (RFC 4121 4.1.1).
func (s *kerberosSession) token(applicationData []byte) ([]byte, error) {
	auth, err := krbtypes.NewAuthenticator(s.crealm, s.cname)
	if err != nil {
		return nil, err
	}
	var bindings [16]byte
	if applicationData != nil {
		var b []byte
		b = binary.LittleEndian.AppendUint32(b, 0) // initiator address type and length
		b = binary.LittleEndian.AppendUint32(b, 0)
		b = binary.LittleEndian.AppendUint32(b, 0) // acceptor address type and length
		b = binary.LittleEndian.AppendUint32(b, 0)
		b = binary.LittleEndian.AppendUint32(b, uint32(len(applicationData)))
		bindings = md5.Sum(append(b, applicationData...))
	}
	checksum := binary.LittleEndian.AppendUint32(nil, 16)
	checksum = append(checksum, bindings[:]...)
	checksum = binary.LittleEndian.AppendUint32(checksum, gssFlags)
	auth.Cksum = krbtypes.Checksum{CksumType: chksumtype.GSSAPI, Checksum: checksum}
	// KerberosTime has whole seconds; the AP-REP echoes ctime and cusec.
	auth.CTime = auth.CTime.Truncate(time.Second)
	s.ctime, s.cusec, s.sendSeq = auth.CTime, auth.Cusec, uint64(auth.SeqNumber)
	request, err := krbmessages.NewAPReq(s.ticket, s.key, auth)
	if err != nil {
		return nil, err
	}
	krbtypes.SetFlag(&request.APOptions, flags.APOptionMutualRequired)
	apReq, err := request.Marshal()
	if err != nil {
		return nil, err
	}
	oid, _ := asn1.Marshal(krb5OID)
	return asn1tools.AddASNAppTag(append(append(oid, 0x01, 0x00), apReq...), 0), nil
}

// accept verifies the listener's AP-REP and takes its subkey.
func (s *kerberosSession) accept(header http.Header) error {
	var raw []byte
	for _, value := range header.Values("WWW-Authenticate") {
		fields := strings.Fields(value)
		if len(fields) == 2 && strings.EqualFold(fields[0], "Negotiate") {
			raw, _ = base64.StdEncoding.DecodeString(fields[1])
		}
	}
	if len(raw) == 0 {
		return errors.New("no mutual-authentication token")
	}
	if raw[0] == 0xa1 { // SPNEGO NegTokenResp around the krb5 token
		var resp spnego.NegTokenResp
		if err := resp.Unmarshal(raw); err != nil || len(resp.ResponseToken) == 0 {
			return errors.New("unreadable SPNEGO response")
		}
		raw = resp.ResponseToken
	}
	var token spnego.KRB5Token
	if err := token.Unmarshal(raw); err != nil {
		return err
	}
	if token.IsKRBError() {
		return token.KRBError
	}
	if !token.IsAPRep() {
		return errors.New("no AP-REP in the reply")
	}
	plain, err := krbcrypto.DecryptEncPart(token.APRep.EncPart, s.key, keyusage.AP_REP_ENCPART)
	if err != nil {
		return err
	}
	var part krbmessages.EncAPRepPart
	if err := part.Unmarshal(plain); err != nil {
		return err
	}
	if !part.CTime.Equal(s.ctime) || part.Cusec != s.cusec {
		return errors.New("AP-REP does not answer this request")
	}
	if part.Subkey.KeyType != 0 {
		if !wrapEtype(part.Subkey.KeyType) {
			return errors.New("the listener's subkey type cannot seal messages")
		}
		s.key, s.acceptorKey = part.Subkey, true
	}
	s.mutualChecked = true
	return nil
}

func wrapEtype(id int32) bool {
	switch id {
	case etypeID.AES128_CTS_HMAC_SHA1_96, etypeID.AES256_CTS_HMAC_SHA1_96, etypeID.AES128_CTS_HMAC_SHA256_128, etypeID.AES256_CTS_HMAC_SHA384_192:
		return true
	}
	return false
}

// RFC 4121 wrap token flags.
const (
	wrapSentByAcceptor = 0x01
	wrapSealed         = 0x02
	wrapAcceptorSubkey = 0x04
)

// wrap seals one message; MS-WSMV takes all but the last len(plain) bytes of
// the token as the signature (60 bytes for AES-SHA1, as Windows produces).
func (s *kerberosSession) wrap(plain []byte) (signature, sealed []byte, err error) {
	flag := byte(wrapSealed)
	if s.acceptorKey {
		flag |= wrapAcceptorSubkey
	}
	token, err := wrapToken(s.key, plain, flag, s.sendSeq, keyusage.GSSAPI_INITIATOR_SEAL)
	if err != nil {
		return nil, nil, err
	}
	s.sendSeq++
	cut := len(token) - len(plain)
	return token[:cut], token[cut:], nil
}

func (s *kerberosSession) unwrap(signature, sealed []byte) ([]byte, error) {
	token := append(append([]byte{}, signature...), sealed...)
	if len(token) < 16 || token[2]&wrapSentByAcceptor == 0 {
		return nil, errors.New("not an acceptor wrap token")
	}
	return unwrapToken(s.key, token, keyusage.GSSAPI_ACCEPTOR_SEAL)
}

func wrapToken(key krbtypes.EncryptionKey, plain []byte, flag byte, seq uint64, usage uint32) ([]byte, error) {
	e, err := krbcrypto.GetEtype(key.KeyType)
	if err != nil {
		return nil, err
	}
	header := []byte{0x05, 0x04, flag, 0xff, 0, 0, 0, 0}
	header = binary.BigEndian.AppendUint64(header, seq)
	// The encrypted copy of the header has EC and RRC zero (RFC 4121 4.2.4).
	_, ciphertext, err := e.EncryptMessage(key.KeyValue, append(append([]byte{}, plain...), header...), usage)
	if err != nil {
		return nil, err
	}
	rrc := 16 + e.GetHMACBitLength()/8
	binary.BigEndian.PutUint16(header[6:], uint16(rrc))
	n := len(ciphertext)
	return append(append(header, ciphertext[n-rrc:]...), ciphertext[:n-rrc]...), nil
}

// unwrapToken undoes the rotation by RRC, or by RRC+EC as Windows sometimes does.
func unwrapToken(key krbtypes.EncryptionKey, token []byte, usage uint32) ([]byte, error) {
	if len(token) < 16 || token[0] != 0x05 || token[1] != 0x04 || token[2]&wrapSealed == 0 || token[3] != 0xff {
		return nil, errors.New("not a sealed wrap token")
	}
	e, err := krbcrypto.GetEtype(key.KeyType)
	if err != nil {
		return nil, err
	}
	ec, rrc := int(binary.BigEndian.Uint16(token[4:])), int(binary.BigEndian.Uint16(token[6:]))
	body := token[16:]
	if len(body) == 0 {
		return nil, errors.New("empty wrap token")
	}
	var plain []byte
	for _, rotation := range []int{rrc, rrc + ec} {
		r := rotation % len(body)
		rotated := append(append([]byte{}, body[r:]...), body[:r]...)
		if plain, err = decryptWrap(e, key, rotated, usage); err == nil {
			break
		}
	}
	if err != nil {
		return nil, err
	}
	if len(plain) < ec+16 {
		return nil, errors.New("short wrap token")
	}
	copyHeader := plain[len(plain)-16:]
	if copyHeader[0] != 0x05 || copyHeader[1] != 0x04 || copyHeader[2] != token[2] {
		return nil, errors.New("wrap token header mismatch")
	}
	return plain[:len(plain)-16-ec], nil
}

func decryptWrap(e etype.EType, key krbtypes.EncryptionKey, ciphertext []byte, usage uint32) ([]byte, error) {
	if len(ciphertext) < e.GetConfounderByteSize()+e.GetHMACBitLength()/8 {
		return nil, errors.New("short ciphertext")
	}
	return e.DecryptMessage(key.KeyValue, ciphertext, usage)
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

// snmpClient uses unconnected UDP, as many devices reply from another address.
func snmpClient(ctx context.Context, r Request, c Credential, timeout time.Duration) (*gosnmp.GoSNMP, Outcome) {
	port := r.Port
	if port == 0 {
		port = 161
	}
	g := &gosnmp.GoSNMP{Target: r.Target, Port: uint16(port), Transport: "udp", Context: ctx, Timeout: timeout, Retries: 0, MaxOids: 1, UseUnconnectedUDPSocket: true}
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
				sec.PrivacyProtocol, ok = snmpPrivacy[strings.ToUpper(strings.ReplaceAll(r.Options.PrivacyProtocol, "-", ""))]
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

// AES192/AES256 use Blumenthal key extension; ...C and ...R use Reeder's.
var snmpPrivacy = map[string]gosnmp.SnmpV3PrivProtocol{"": gosnmp.AES, "AES": gosnmp.AES, "AES128": gosnmp.AES, "AES192": gosnmp.AES192, "AES256": gosnmp.AES256, "AES192C": gosnmp.AES192C, "AES256C": gosnmp.AES256C, "AES192R": gosnmp.AES192C, "AES256R": gosnmp.AES256C, "DES": gosnmp.DES}

func checkSNMP(ctx context.Context, r Request, c Credential) Outcome {
	return checkSNMPBounded(ctx, r, c, DefaultConfig())
}

// checkSNMPBounded tries v2c then v1 for "2c/1", and Blumenthal then Reeder
// for AES-192/256, within one time budget.
func checkSNMPBounded(ctx context.Context, r Request, c Credential, config Config) Outcome {
	if r.Options.Capability != "" && r.Options.Capability != "system" {
		return failure(Configuration, "invalid_configuration")
	}
	type attempt struct{ version, privacy, variant string }
	var attempts []attempt
	switch version := strings.ToLower(r.Options.SNMPVersion); version {
	case "2c/1":
		attempts = []attempt{{version: "2c"}, {version: "1"}}
	case "", "3":
		privacy := strings.ToUpper(strings.ReplaceAll(r.Options.PrivacyProtocol, "-", ""))
		if (privacy == "AES192" || privacy == "AES256") && strings.EqualFold(r.Options.SecurityLevel, "authpriv") {
			attempts = []attempt{{version, privacy, "blumenthal"}, {version, privacy + "C", "reeder"}}
		} else {
			attempts = []attempt{{version: version}}
		}
	default:
		attempts = []attempt{{version: version}}
	}
	var out Outcome
	for i, a := range attempts {
		budget := 5 * time.Second
		if deadline, ok := ctx.Deadline(); ok {
			budget = time.Until(deadline) / time.Duration(len(attempts)-i)
		}
		try := r
		try.Options.SNMPVersion = a.version
		if a.privacy != "" {
			try.Options.PrivacyProtocol = a.privacy
		}
		var retry bool
		out, retry = snmpAttempt(ctx, try, c, config, budget)
		label := map[string]string{"1": "v1", "2c": "v2c", "3": "v3", "": "v3"}[a.version]
		out = out.with("snmp_version", label).with("key_extension", a.variant)
		if !retry || ctx.Err() != nil {
			break
		}
	}
	return out
}

// snmpAttempt also reports whether another version or key extension may succeed.
func snmpAttempt(parent context.Context, r Request, c Credential, config Config, budget time.Duration) (Outcome, bool) {
	ctx, cancel := context.WithTimeout(parent, budget)
	defer cancel()
	g, out := snmpClient(ctx, r, c, budget)
	if g == nil {
		return out, false
	}
	if err := g.Connect(); err != nil {
		return hostNetworkFailure(err), false
	}
	defer g.Conn.Close()
	stop := bindContext(ctx, g.Conn)
	defer stop()
	var datagrams *hostDatagramConn
	if udp, ok := g.Conn.(*net.UDPConn); ok {
		reportPortUnreachable(udp)
		datagrams = &hostDatagramConn{UDPConn: udp, max: config.MaxResponseBytes}
		g.Conn = datagrams
	}
	packet, err := g.Get([]string{".1.3.6.1.2.1.1.2.0"})
	if err != nil && datagrams != nil && datagrams.report != "" && !errors.Is(err, gosnmp.ErrDecryption) {
		// gosnmp discarded the device's unauthenticated rejection report.
		err = map[string]error{"seclevel": gosnmp.ErrUnknownSecurityLevel, "unknownuser": gosnmp.ErrUnknownUsername, "wrongdigest": gosnmp.ErrWrongDigest, "decrypt": gosnmp.ErrDecryption}[datagrams.report]
		packet = nil
	}
	if err != nil {
		report := func(name string) Outcome {
			o := failure(Authentication, "authentication_failed").with("snmp_report", name)
			if packet != nil && len(packet.Variables) == 1 {
				o = o.with("oid", strings.TrimPrefix(packet.Variables[0].Name, "."))
			}
			return o
		}
		switch {
		case errors.Is(err, gosnmp.ErrUnknownUsername):
			return report("unknownuser"), false
		case errors.Is(err, gosnmp.ErrWrongDigest):
			return report("wrongdigest"), false
		case errors.Is(err, gosnmp.ErrDecryption):
			return report("decrypt"), true
		case errors.Is(err, gosnmp.ErrUnknownSecurityLevel):
			o := report("seclevel")
			o.Authentication, o.Code, o.Message = Unknown, "method_not_offered", messages["method_not_offered"]
			return o, false
		case errors.Is(err, gosnmp.ErrNotInTimeWindow), errors.Is(err, gosnmp.ErrUnknownEngineID), errors.Is(err, gosnmp.ErrUnknownReportPDU),
			errors.Is(err, gosnmp.ErrUnknownSecurityModels), errors.Is(err, gosnmp.ErrInvalidMsgs), errors.Is(err, gosnmp.ErrUnknownPDUHandlers):
			name := "report"
			if errors.Is(err, gosnmp.ErrNotInTimeWindow) {
				name = "timewindow"
			} else if errors.Is(err, gosnmp.ErrUnknownEngineID) {
				name = "unknownengine"
			}
			o := report(name)
			o.Authentication, o.Code, o.Message = Unknown, "protocol_error", messages["protocol_error"]
			return o, false
		case parent.Err() != nil:
			return hostNetworkFailure(parent.Err()), false
		case isErrno(err, syscall.ECONNREFUSED, wsaECONNREFUSED, wsaECONNRESET):
			return failure(Connectivity, "connection_refused"), false
		case ctx.Err() != nil || strings.Contains(err.Error(), "timeout"):
			// Agents commonly silently discard bad communities; silence is inconclusive.
			return failure(Connectivity, "timeout"), true
		}
		return hostNetworkFailure(err), true
	}
	if packet == nil {
		return failure(Authentication, "protocol_error"), true
	}
	if packet.Error == gosnmp.AuthorizationError || packet.Error == gosnmp.NoAccess {
		if g.Version == gosnmp.Version3 {
			return failure(Authorization, "permission_denied").with("snmp_error", packet.Error.String()), false
		}
		return failure(Authentication, "forbidden"), false
	}
	if packet.Error == gosnmp.NoError && len(packet.Variables) == 1 && packet.Variables[0].Type == gosnmp.ObjectIdentifier {
		value, _ := packet.Variables[0].Value.(string)
		return authorized().with("sys_object_id", strings.TrimPrefix(value, ".")), false
	}
	return authenticated().with("snmp_error", packet.Error.String()), false
}

// USM rejection reports (RFC 3414 3.2); agents send them unauthenticated, and
// gosnmp discards those.
var usmRejections = map[string]string{
	".1.3.6.1.6.3.15.1.1.1.0": "seclevel",
	".1.3.6.1.6.3.15.1.1.3.0": "unknownuser",
	".1.3.6.1.6.3.15.1.1.5.0": "wrongdigest",
	".1.3.6.1.6.3.15.1.1.6.0": "decrypt",
}

// hostDatagramConn bounds datagram size and records USM rejection reports.
type hostDatagramConn struct {
	*net.UDPConn
	max    int64
	sent   []int64
	report string
}

func (c *hostDatagramConn) Write(p []byte) (int, error) {
	c.note(p)
	return c.UDPConn.Write(p)
}

func (c *hostDatagramConn) WriteTo(p []byte, addr net.Addr) (int, error) {
	c.note(p)
	return c.UDPConn.WriteTo(p, addr)
}

func (c *hostDatagramConn) Read(p []byte) (int, error) {
	n, _, err := c.ReadFrom(p)
	return n, err
}

func (c *hostDatagramConn) ReadFrom(p []byte) (int, net.Addr, error) {
	if int64(len(p)) > c.max+1 {
		p = p[:c.max+1]
	}
	n, addr, err := c.UDPConn.ReadFrom(p)
	if int64(n) > c.max {
		return 0, addr, errHostResponseLimit
	}
	if err == nil {
		c.check(p[:n])
	}
	return n, addr, err
}

func (c *hostDatagramConn) check(p []byte) {
	msg, err := ber.DecodePacketErr(p)
	if err != nil || len(msg.Children) != 4 || len(msg.Children[3].Children) != 3 {
		return
	}
	id, flags, ok := snmpV3Header(msg)
	pdu := msg.Children[3].Children[2]
	if !ok || flags&byte(gosnmp.AuthNoPriv) != 0 || !slices.Contains(c.sent, id) ||
		pdu.ClassType != ber.ClassContext || pdu.Tag != ber.Tag(gosnmp.Report&0x1f) || len(pdu.Children) != 4 {
		return
	}
	bindings := pdu.Children[3].Children
	if len(bindings) != 1 || len(bindings[0].Children) != 2 || bindings[0].Children[0].Tag != ber.TagObjectIdentifier {
		return
	}
	var oid asn1.ObjectIdentifier
	raw := append([]byte{byte(ber.TagObjectIdentifier), byte(bindings[0].Children[0].Data.Len())}, bindings[0].Children[0].Data.Bytes()...)
	if _, err := asn1.Unmarshal(raw, &oid); err == nil {
		if name := usmRejections["."+oid.String()]; name != "" {
			c.report = name
		}
	}
}

func (c *hostDatagramConn) note(p []byte) {
	if msg, err := ber.DecodePacketErr(p); err == nil && len(c.sent) < 16 {
		if id, _, ok := snmpV3Header(msg); ok {
			c.sent = append(c.sent, id)
		}
	}
}

func snmpV3Header(msg *ber.Packet) (id int64, flags byte, ok bool) {
	if len(msg.Children) < 2 || len(msg.Children[1].Children) != 4 {
		return 0, 0, false
	}
	version, _ := msg.Children[0].Value.(int64)
	header := msg.Children[1].Children
	id, isInt := header[0].Value.(int64)
	if version != 3 || !isInt || header[2].Data.Len() != 1 {
		return 0, 0, false
	}
	return id, header[2].Data.Bytes()[0], true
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
	client.Timeout = 0 // the context deadline bounds the whole check
	if _, ok := ctx.Deadline(); !ok {
		client.Timeout = 15 * time.Second
	}
	client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	var dialErr firstError // written by the transport's dial goroutine
	dialer := &net.Dialer{}
	client.Transport = &hostBoundedHTTP{base: &http.Transport{TLSClientConfig: tc, MaxResponseHeaderBytes: 32768, DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
		conn, e := dialer.DialContext(ctx, network, addr)
		if e != nil {
			dialErr.set(e)
		}
		return conn, e
	}}, max: config.MaxResponseBytes}
	vim, err := vim25.NewClient(ctx, client)
	if err != nil {
		if e := dialErr.get(); e != nil {
			return connectFailure(e)
		}
		if vimsoap.IsSoapFault(err) || isTransportError(ctx, err) {
			return vsphereFailure(err, false)
		}
		return failure(Connectivity, "unexpected_service").with("reason", err.Error())
	}
	apiType := vim.ServiceContent.About.ApiType
	if r.Kind == VCenter && apiType != "VirtualCenter" {
		// An ESXi host (HostAgent) gets no password.
		return failure(Connectivity, "unexpected_service").with("api_type", apiType).with("reason", "not a vCenter Server")
	}
	g := &govmomi.Client{Client: vim, SessionManager: session.NewManager(vim)}
	if err = g.Login(ctx, url.UserPassword(c.Get("username"), c.Get("password"))); err != nil {
		return vsphereFailure(err, false).with("fault", faultText(err))
	}
	defer func() {
		cleanup, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		_ = g.Logout(cleanup)
	}()
	if r.Options.Capability == "" {
		return authenticated().with("api_type", apiType)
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

func faultText(err error) string {
	if vimsoap.IsSoapFault(err) {
		return vimsoap.ToSoapFault(err).String
	}
	return ""
}

// isTransportError tells network and TLS failures from a non-vSphere endpoint.
func isTransportError(ctx context.Context, err error) bool {
	var op *net.OpError
	var dns *net.DNSError
	var ne net.Error
	return ctx.Err() != nil || errors.As(err, &op) || errors.As(err, &dns) || (errors.As(err, &ne) && ne.Timeout()) ||
		errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) || errors.Is(err, errHostResponseLimit) ||
		networkFailure(err).Code != "connection_failed"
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

type firstError struct {
	mu  sync.Mutex
	err error
}

func (f *firstError) set(err error) {
	f.mu.Lock()
	if f.err == nil {
		f.err = err
	}
	f.mu.Unlock()
}

func (f *firstError) get() error { f.mu.Lock(); defer f.mu.Unlock(); return f.err }

// connectFailure marks a failure to open the connection: the device was not reached.
func connectFailure(err error) Outcome {
	return hostNetworkFailure(err).with("step", "connect")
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
