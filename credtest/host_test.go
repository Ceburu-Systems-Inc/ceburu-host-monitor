package credtest

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/hmac"
	"crypto/md5"
	"crypto/rand"
	"crypto/rc4"
	"crypto/rsa"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"encoding/pem"
	"errors"
	"hash"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"
	"unicode/utf16"

	ber "github.com/go-asn1-ber/asn1-ber"
	"github.com/gosnmp/gosnmp"
	"github.com/hirochachacha/go-smb2"
	"github.com/vmware/govmomi/simulator"
	"golang.org/x/crypto/md4"
	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/knownhosts"
)

func TestHostProbesValidateBeforeConnecting(t *testing.T) {
	probes := hostProbes(DefaultConfig())
	for _, kind := range []Kind{SSH, WinRM, WMI, SMB, SNMP, LDAP, VSphere, ESXi} {
		t.Run(string(kind), func(t *testing.T) {
			p := probes[kind]
			if p == nil {
				t.Fatal("missing host probe")
			}
			got := p.Check(context.Background(), Request{Kind: kind, Target: "127.0.0.1"}, NewCredential(nil))
			if got.Authentication == Passed {
				t.Fatalf("empty credential authenticated: %+v", got)
			}
		})
	}
}

func sshCredentialFixture(t *testing.T, noAuth ...bool) (Request, Credential) {
	t.Helper()
	_, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	signer, err := ssh.NewSignerFromKey(key)
	if err != nil {
		t.Fatal(err)
	}
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { listener.Close() })
	server := &ssh.ServerConfig{PasswordCallback: func(_ ssh.ConnMetadata, password []byte) (*ssh.Permissions, error) {
		if string(password) != "fixture-password" {
			return nil, errors.New("rejected")
		}
		return nil, nil
	}}
	if len(noAuth) > 0 && noAuth[0] {
		server.NoClientAuth = true
	}
	server.AddHostKey(signer)
	go func() {
		conn, e := listener.Accept()
		if e != nil {
			return
		}
		defer conn.Close()
		session, chans, reqs, e := ssh.NewServerConn(conn, server)
		if e != nil {
			return
		}
		defer session.Close()
		go ssh.DiscardRequests(reqs)
		for ch := range chans {
			ch.Reject(ssh.Prohibited, "no command allowed")
		}
	}()
	host, portText, _ := net.SplitHostPort(listener.Addr().String())
	port, _ := strconv.Atoi(portText)
	path := filepath.Join(t.TempDir(), "known_hosts")
	if err = os.WriteFile(path, []byte(knownhosts.Line([]string{knownhosts.Normalize(listener.Addr().String())}, signer.PublicKey())+"\n"), 0600); err != nil {
		t.Fatal(err)
	}
	return Request{Kind: SSH, Target: host, Port: port}, NewCredential(map[string]string{"username": "fixture", "password": "fixture-password", "known_hosts_file": path})
}

func TestSSHSeparatesTrustAuthenticationAndPermission(t *testing.T) {
	for _, scenario := range []string{"accepted", "rejected", "trust", "permission", "public"} {
		t.Run(scenario, func(t *testing.T) {
			r, c := sshCredentialFixture(t, scenario == "public")
			want := "authenticated"
			switch scenario {
			case "public":
				want = "public_endpoint"
			case "rejected":
				c.fields["password"] = "wrong-password"
				want = "authentication_failed"
			case "trust":
				if err := os.WriteFile(c.Get("known_hosts_file"), nil, 0600); err != nil {
					t.Fatal(err)
				}
				want = "trust_failed"
			case "permission":
				r.Options.Capability = "host"
				want = "permission_denied"
			}
			ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
			defer cancel()
			got := checkSSH(ctx, r, c, DefaultConfig())
			if got.Code != want {
				t.Fatalf("got %+v, want %s", got, want)
			}
		})
	}
}

func TestSSHUnrelatedCommandFailureStaysUnknown(t *testing.T) {
	got := permissionOutcome(errors.New("unrelated execution error"))
	if got.Authentication != Passed || got.Authorization != Unknown {
		t.Fatalf("execution error became permission denial: %+v", got)
	}
}

func sshServer(t *testing.T, config *ssh.ServerConfig) Request {
	t.Helper()
	_, key, _ := ed25519.GenerateKey(rand.Reader)
	signer, _ := ssh.NewSignerFromKey(key)
	config.AddHostKey(signer)
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { listener.Close() })
	go func() {
		for {
			conn, e := listener.Accept()
			if e != nil {
				return
			}
			go func() {
				defer conn.Close()
				session, chans, reqs, e := ssh.NewServerConn(conn, config)
				if e != nil {
					return
				}
				defer session.Close()
				go ssh.DiscardRequests(reqs)
				for ch := range chans {
					ch.Reject(ssh.Prohibited, "no channels")
				}
			}()
		}
	}()
	host, port, _ := net.SplitHostPort(listener.Addr().String())
	r := Request{Kind: SSH, Target: host, Options: Options{AllowInsecure: true}}
	r.Port, _ = strconv.Atoi(port)
	return r
}

func runSSH(t *testing.T, r Request, fields map[string]string) Outcome {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if fields["username"] == "" {
		fields["username"] = "fixture"
	}
	return checkSSH(ctx, r, NewCredential(fields), DefaultConfig())
}

func TestSSHPasswordAndKeyboardInteractiveUseOneAttempt(t *testing.T) {
	var passwordTries, keyboardTries atomic.Int32
	both := &ssh.ServerConfig{
		PasswordCallback: func(_ ssh.ConnMetadata, p []byte) (*ssh.Permissions, error) {
			passwordTries.Add(1)
			if string(p) == "fixture-password" {
				return nil, nil
			}
			return nil, errors.New("rejected")
		},
		KeyboardInteractiveCallback: func(_ ssh.ConnMetadata, challenge ssh.KeyboardInteractiveChallenge) (*ssh.Permissions, error) {
			keyboardTries.Add(1)
			answers, err := challenge("", "", []string{"Password: "}, []bool{false})
			if err == nil && len(answers) == 1 && answers[0] == "fixture-password" {
				return nil, nil
			}
			return nil, errors.New("rejected")
		},
	}
	r := sshServer(t, both)
	if got := runSSH(t, r, map[string]string{"password": "fixture-password"}); got.Code != "authenticated" || !strings.HasPrefix(got.Details["host_key"], "SHA256:") {
		t.Fatalf("accepted: %+v", got)
	}
	passwordTries.Store(0)
	if got := runSSH(t, r, map[string]string{"password": "wrong"}); got.Code != "authentication_failed" || got.Authentication != Failed {
		t.Fatalf("rejected: %+v", got)
	}
	if passwordTries.Load() != 1 || keyboardTries.Load() != 0 {
		t.Fatalf("a wrong password cost %d password and %d keyboard attempts", passwordTries.Load(), keyboardTries.Load())
	}

	// PAM-style servers offer only keyboard-interactive.
	keyboardOnly := &ssh.ServerConfig{KeyboardInteractiveCallback: both.KeyboardInteractiveCallback}
	r = sshServer(t, keyboardOnly)
	if got := runSSH(t, r, map[string]string{"password": "fixture-password"}); got.Code != "authenticated" {
		t.Fatalf("keyboard-interactive: %+v", got)
	}
	if got := runSSH(t, r, map[string]string{"password": "wrong"}); got.Code != "authentication_failed" {
		t.Fatalf("keyboard-interactive rejected: %+v", got)
	}
}

func TestSSHNeverCallsARefusedMethodAWrongPassword(t *testing.T) {
	keyOnly := &ssh.ServerConfig{PublicKeyCallback: func(ssh.ConnMetadata, ssh.PublicKey) (*ssh.Permissions, error) {
		return nil, errors.New("unknown key")
	}}
	got := runSSH(t, sshServer(t, keyOnly), map[string]string{"password": "fixture-password"})
	if got.Code != "method_not_offered" || got.Authentication != Unknown || got.Details["offered_methods"] != "publickey" {
		t.Fatalf("got %+v", got)
	}
}

func TestSSHExtraPromptIsNotAnsweredWithThePassword(t *testing.T) {
	var sawCode string
	otp := &ssh.ServerConfig{KeyboardInteractiveCallback: func(_ ssh.ConnMetadata, challenge ssh.KeyboardInteractiveChallenge) (*ssh.Permissions, error) {
		if _, err := challenge("", "", []string{"Password: "}, []bool{false}); err != nil {
			return nil, err
		}
		answers, err := challenge("", "", []string{"Verification code: "}, []bool{false})
		if err == nil && len(answers) > 0 {
			sawCode = answers[0]
		}
		return nil, errors.New("no code")
	}}
	got := runSSH(t, sshServer(t, otp), map[string]string{"password": "fixture-password"})
	if got.Code != "additional_verification" || got.Authentication != Unknown || sawCode != "" {
		t.Fatalf("got %+v; code prompt answered with %q", got, sawCode)
	}
}

func TestSSHHostKeyNeedsKnownHostsOrOptIn(t *testing.T) {
	server := &ssh.ServerConfig{PasswordCallback: func(ssh.ConnMetadata, []byte) (*ssh.Permissions, error) { return nil, nil }}
	r := sshServer(t, server)
	r.Options.AllowInsecure = false
	if got := runSSH(t, r, map[string]string{"password": "fixture-password"}); got.Code != "invalid_configuration" {
		t.Fatalf("unverified host key accepted without opt-in: %+v", got)
	}
}

func TestSSHPrivateKeyFormatsAndPassphrases(t *testing.T) {
	_, edKey, _ := ed25519.GenerateKey(rand.Reader)
	rsaKey, _ := rsa.GenerateKey(rand.Reader, 2048)
	openssh, _ := ssh.MarshalPrivateKey(edKey, "")
	encrypted, _ := ssh.MarshalPrivateKeyWithPassphrase(edKey, "", []byte("fixture-passphrase"))
	pkcs1 := &pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(rsaKey)}
	edPublic, _ := ssh.NewPublicKey(edKey.Public())
	rsaPublic, _ := ssh.NewPublicKey(&rsaKey.PublicKey)
	server := &ssh.ServerConfig{PublicKeyCallback: func(_ ssh.ConnMetadata, key ssh.PublicKey) (*ssh.Permissions, error) {
		if string(key.Marshal()) == string(edPublic.Marshal()) || string(key.Marshal()) == string(rsaPublic.Marshal()) {
			return nil, nil
		}
		return nil, errors.New("unknown key")
	}}
	r := sshServer(t, server)
	r.Options.AuthMethod = "private_key"
	_, otherKey, _ := ed25519.GenerateKey(rand.Reader)
	other, _ := ssh.MarshalPrivateKey(otherKey, "")
	crlf := strings.ReplaceAll(string(pem.EncodeToMemory(openssh)), "\n", "\r\n")
	for name, tc := range map[string]struct {
		key, passphrase, want string
	}{
		"openssh-ed25519":    {string(pem.EncodeToMemory(openssh)), "", "authenticated"},
		"openssh-crlf":       {crlf, "", "authenticated"},
		"pem-rsa":            {string(pem.EncodeToMemory(pkcs1)), "", "authenticated"},
		"encrypted":          {string(pem.EncodeToMemory(encrypted)), "fixture-passphrase", "authenticated"},
		"missing-passphrase": {string(pem.EncodeToMemory(encrypted)), "", "key_passphrase_required"},
		"wrong-passphrase":   {string(pem.EncodeToMemory(encrypted)), "wrong", "key_passphrase_incorrect"},
		"garbage":            {"-----BEGIN OPENSSH PRIVATE KEY-----\nnot a key\n-----END OPENSSH PRIVATE KEY-----", "", "key_invalid"},
		"unknown-key":        {string(pem.EncodeToMemory(other)), "", "authentication_failed"},
	} {
		t.Run(name, func(t *testing.T) {
			got := runSSH(t, r, map[string]string{"private_key": tc.key, "private_key_passphrase": tc.passphrase})
			if got.Code != tc.want {
				t.Fatalf("got %+v, want %s", got, tc.want)
			}
		})
	}
}

func TestSSHLegacyAlgorithmsOnlyWithOptIn(t *testing.T) {
	legacy := &ssh.ServerConfig{PasswordCallback: func(ssh.ConnMetadata, []byte) (*ssh.Permissions, error) { return nil, nil }}
	legacy.KeyExchanges = []string{"diffie-hellman-group1-sha1"}
	legacy.Ciphers = []string{"aes128-cbc"}
	r := sshServer(t, legacy)
	if got := runSSH(t, r, map[string]string{"password": "fixture-password"}); got.Code != "authenticated" {
		t.Fatalf("legacy device: %+v", got)
	}
	// With a verified host key the modern defaults stay in force.
	r.Options.AllowInsecure = false
	path := t.TempDir() + "/known_hosts"
	got := runSSH(t, r, map[string]string{"password": "fixture-password", "known_hosts_file": writeFile(t, path, "")})
	if got.Code != "unsupported_algorithm" || got.Details["algorithm"] != "key exchange" {
		t.Fatalf("legacy algorithms without opt-in: %+v", got)
	}
}

func writeFile(t *testing.T, path, content string) string {
	t.Helper()
	if err := os.WriteFile(path, []byte(content), 0600); err != nil {
		t.Fatal(err)
	}
	return path
}

// ntlmWinRM implements NTLMv2 and MS-WSMV sealing from the specifications, independently of the client.
type ntlmWinRM struct {
	user, domain, password string
	seal                   bool   // HTTP listener: every SOAP body sealed
	basicOnly              bool   // offers only Basic
	offer                  string // overrides the offered scheme, e.g. Kerberos
	accessDenied           bool
	noShell                bool

	mu      sync.Mutex
	conns   map[string]*ntlmConn
	actions []string
	cbt     bool
	basic   string
}

type ntlmConn struct {
	challenge              []byte
	authed                 bool
	clientSeal, serverSeal *rc4.Cipher
	clientSign, serverSign []byte
	recvSeq, sendSeq       uint32
}

func utf16le(s string) []byte {
	units := utf16.Encode([]rune(s))
	b := make([]byte, len(units)*2)
	for i, u := range units {
		binary.LittleEndian.PutUint16(b[i*2:], u)
	}
	return b
}

func hmacMD5(key []byte, parts ...[]byte) []byte {
	m := hmac.New(md5.New, key)
	for _, p := range parts {
		m.Write(p)
	}
	return m.Sum(nil)
}

func (s *ntlmWinRM) challengeMessage(challenge []byte) []byte {
	name := utf16le("FIXTURE")
	var info bytes.Buffer
	for _, av := range []struct {
		id    uint16
		value []byte
	}{{2, name}, {1, utf16le("SERVER")}, {7, make([]byte, 8)}, {0, nil}} {
		binary.Write(&info, binary.LittleEndian, av.id)
		binary.Write(&info, binary.LittleEndian, uint16(len(av.value)))
		info.Write(av.value)
	}
	m := make([]byte, 56)
	copy(m, "NTLMSSP\x00")
	binary.LittleEndian.PutUint32(m[8:], 2)
	binary.LittleEndian.PutUint16(m[12:], uint16(len(name)))
	binary.LittleEndian.PutUint16(m[14:], uint16(len(name)))
	binary.LittleEndian.PutUint32(m[16:], 56)
	binary.LittleEndian.PutUint32(m[20:], 0xe2898235)
	copy(m[24:], challenge)
	binary.LittleEndian.PutUint16(m[40:], uint16(info.Len()))
	binary.LittleEndian.PutUint16(m[42:], uint16(info.Len()))
	binary.LittleEndian.PutUint32(m[44:], uint32(56+len(name)))
	copy(m[48:], []byte{10, 0, 0x63, 0x45, 0, 0, 0, 15})
	return append(append(m, name...), info.Bytes()...)
}

func (s *ntlmWinRM) verify(c *ntlmConn, m []byte) bool {
	field := func(at int) []byte {
		n, off := int(binary.LittleEndian.Uint16(m[at:])), int(binary.LittleEndian.Uint32(m[at+4:]))
		if off+n > len(m) {
			return nil
		}
		return m[off : off+n]
	}
	if len(m) < 64 {
		return false
	}
	nt, domain, user, encryptedKey := field(20), field(28), field(36), field(52)
	flags := binary.LittleEndian.Uint32(m[60:])
	if len(nt) < 48 || !bytes.EqualFold(user, utf16le(s.user)) {
		return false
	}
	ntHash := md4.New()
	ntHash.Write(utf16le(s.password))
	key := hmacMD5(ntHash.Sum(nil), utf16le(strings.ToUpper(s.user)), domain)
	proof, blob := nt[:16], nt[16:]
	if !hmac.Equal(proof, hmacMD5(key, c.challenge, blob)) {
		return false
	}
	for info := blob[28:]; len(info) >= 4; {
		id, n := binary.LittleEndian.Uint16(info), int(binary.LittleEndian.Uint16(info[2:]))
		if id == 0x0a && n == 16 {
			s.cbt = true
		}
		if len(info) < 4+n || id == 0 {
			break
		}
		info = info[4+n:]
	}
	exported := hmacMD5(key, proof)
	if flags&0x40000000 != 0 {
		cipher, _ := rc4.NewCipher(exported)
		plain := make([]byte, len(encryptedKey))
		cipher.XORKeyStream(plain, encryptedKey)
		exported = plain
	}
	derive := func(magic string) []byte {
		h := md5.Sum(append(append([]byte{}, exported...), magic+"\x00"...))
		return h[:]
	}
	c.clientSeal, _ = rc4.NewCipher(derive("session key to client-to-server sealing key magic constant"))
	c.serverSeal, _ = rc4.NewCipher(derive("session key to server-to-client sealing key magic constant"))
	c.clientSign = derive("session key to client-to-server signing key magic constant")
	c.serverSign = derive("session key to server-to-client signing key magic constant")
	return true
}

func (s *ntlmWinRM) unseal(c *ntlmConn, body []byte, contentType string) ([]byte, bool) {
	const marker = "Content-Type: application/octet-stream\r\n"
	start, end := bytes.Index(body, []byte(marker)), bytes.LastIndex(body, []byte("--Encrypted Boundary--"))
	if !strings.Contains(contentType, "HTTP-SPNEGO-session-encrypted") || start < 0 || end < start+len(marker)+20 {
		return nil, false
	}
	stream := body[start+len(marker) : end]
	if binary.LittleEndian.Uint32(stream) != 16 {
		return nil, false
	}
	signature, sealed := stream[4:20], stream[20:]
	plain := make([]byte, len(sealed))
	c.clientSeal.XORKeyStream(plain, sealed)
	seq := make([]byte, 4)
	binary.LittleEndian.PutUint32(seq, c.recvSeq)
	checksum := make([]byte, 8)
	c.clientSeal.XORKeyStream(checksum, hmacMD5(c.clientSign, seq, plain)[:8])
	if !bytes.Equal(signature[4:12], checksum) || !bytes.Equal(signature[12:16], seq) {
		return nil, false
	}
	c.recvSeq++
	return plain, true
}

func (s *ntlmWinRM) sealReply(c *ntlmConn, plain []byte) ([]byte, string) {
	sealed := make([]byte, len(plain))
	c.serverSeal.XORKeyStream(sealed, plain)
	seq := make([]byte, 4)
	binary.LittleEndian.PutUint32(seq, c.sendSeq)
	checksum := make([]byte, 8)
	c.serverSeal.XORKeyStream(checksum, hmacMD5(c.serverSign, seq, plain)[:8])
	c.sendSeq++
	signature := append(append([]byte{1, 0, 0, 0}, checksum...), seq...)
	body := "--Encrypted Boundary\r\n\tContent-Type: application/HTTP-SPNEGO-session-encrypted\r\n" +
		"\tOriginalContent: type=application/soap+xml;charset=UTF-8;Length=" + strconv.Itoa(len(plain)) + "\r\n" +
		"--Encrypted Boundary\r\n\tContent-Type: application/octet-stream\r\n" +
		string([]byte{16, 0, 0, 0}) + string(signature) + string(sealed) + "--Encrypted Boundary--\r\n"
	return []byte(body), `multipart/encrypted;protocol="application/HTTP-SPNEGO-session-encrypted";boundary="Encrypted Boundary"`
}

const shellCreated = `<s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope" xmlns:a="http://schemas.xmlsoap.org/ws/2004/08/addressing" xmlns:w="http://schemas.dmtf.org/wbem/wsman/1/wsman.xsd"><s:Body><x:ResourceCreated xmlns:x="http://schemas.xmlsoap.org/ws/2004/09/transfer"><a:ReferenceParameters><w:SelectorSet><w:Selector Name="ShellId">FIXTURE-SHELL</w:Selector></w:SelectorSet></a:ReferenceParameters></x:ResourceCreated></s:Body></s:Envelope>`

const accessDeniedFault = `<s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope" xmlns:w="http://schemas.dmtf.org/wbem/wsman/1/wsman.xsd"><s:Body><s:Fault><s:Code><s:Value>s:Sender</s:Value><s:Subcode><s:Value>w:AccessDenied</s:Value></s:Subcode></s:Code><s:Reason><s:Text xml:lang="en-US">Access is denied. </s:Text></s:Reason><s:Detail><f:WSManFault xmlns:f="http://schemas.microsoft.com/wbem/wsman/1/wsmanfault" Code="5"><f:Message>Access is denied. </f:Message></f:WSManFault></s:Detail></s:Fault></s:Body></s:Envelope>`

func (s *ntlmWinRM) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.conns == nil {
		s.conns = map[string]*ntlmConn{}
	}
	body, _ := io.ReadAll(r.Body)
	c := s.conns[r.RemoteAddr]
	auth := r.Header.Get("Authorization")
	challenge := func() {
		switch {
		case s.offer != "":
			w.Header().Set("WWW-Authenticate", s.offer)
		case s.basicOnly:
			w.Header().Set("WWW-Authenticate", `Basic realm="WSMAN"`)
		default:
			w.Header().Add("WWW-Authenticate", "Negotiate")
			w.Header().Add("WWW-Authenticate", `Basic realm="WSMAN"`)
		}
		w.WriteHeader(http.StatusUnauthorized)
	}
	switch {
	case strings.HasPrefix(auth, "Basic "):
		s.basic = auth
		if s.basicOnly && auth == "Basic "+base64.StdEncoding.EncodeToString([]byte(s.user+":"+s.password)) {
			c = &ntlmConn{authed: true}
			break
		}
		challenge()
		return
	case strings.HasPrefix(auth, "Negotiate ") && s.offer == "" && !s.basicOnly:
		token, _ := base64.StdEncoding.DecodeString(strings.TrimPrefix(auth, "Negotiate "))
		if len(token) < 12 {
			challenge()
			return
		}
		switch binary.LittleEndian.Uint32(token[8:]) {
		case 1:
			c = &ntlmConn{challenge: make([]byte, 8)}
			rand.Read(c.challenge)
			s.conns[r.RemoteAddr] = c
			w.Header().Set("WWW-Authenticate", "Negotiate "+base64.StdEncoding.EncodeToString(s.challengeMessage(c.challenge)))
			w.WriteHeader(http.StatusUnauthorized)
			return
		case 3:
			if c == nil || !s.verify(c, token) {
				delete(s.conns, r.RemoteAddr)
				challenge()
				return
			}
			c.authed = true
			if len(body) == 0 {
				w.WriteHeader(http.StatusOK)
				return
			}
		}
	}
	if c == nil || !c.authed {
		challenge()
		return
	}
	if s.seal && c.clientSeal != nil {
		plain, ok := s.unseal(c, body, r.Header.Get("Content-Type"))
		if !ok {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		body = plain
	}
	action := "create"
	if bytes.Contains(body, []byte("transfer/Delete")) {
		action = "delete"
	}
	s.actions = append(s.actions, action)
	reply, status := shellCreated, http.StatusOK
	switch {
	case s.accessDenied:
		reply, status = accessDeniedFault, http.StatusInternalServerError
	case action == "delete":
		reply = `<s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope"><s:Body/></s:Envelope>`
	case s.noShell:
		reply = `<s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope"><s:Body/></s:Envelope>`
	}
	if s.seal && c.serverSeal != nil {
		sealed, contentType := s.sealReply(c, []byte(reply))
		w.Header().Set("Content-Type", contentType)
		w.WriteHeader(status)
		w.Write(sealed)
		return
	}
	w.Header().Set("Content-Type", soapContentType)
	w.WriteHeader(status)
	w.Write([]byte(reply))
}

func winrmFixture(t *testing.T, s *ntlmWinRM, tls bool) Request {
	r, _ := winrmServer(t, s, tls)
	return r
}

func winrmServer(t *testing.T, s *ntlmWinRM, tls bool) (Request, *httptest.Server) {
	t.Helper()
	server := httptest.NewUnstartedServer(s)
	if tls {
		server.StartTLS()
	} else {
		server.Start()
	}
	t.Cleanup(server.Close)
	u, _ := url.Parse(server.URL)
	port, _ := strconv.Atoi(u.Port())
	r := Request{Kind: WinRM, Target: u.Hostname(), Port: port, Options: Options{AllowInsecure: true, TLSMode: "disable"}}
	if tls {
		r.Options.TLSMode = "unverified"
	}
	return r, server
}

func checkWinRMFixture(t *testing.T, r Request, user, password string) Outcome {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	return checkWinRM(ctx, r, NewCredential(map[string]string{"username": user, "password": password}), DefaultConfig())
}

func TestWinRMSignInOverSealedHTTPAndTLS(t *testing.T) {
	for _, tls := range []bool{false, true} {
		t.Run(map[bool]string{false: "http-sealed", true: "https"}[tls], func(t *testing.T) {
			s := &ntlmWinRM{user: "fixture", domain: "FIXTURE", password: "fixture-password", seal: !tls}
			r := winrmFixture(t, s, tls)
			got := checkWinRMFixture(t, r, `FIXTURE\fixture`, "fixture-password")
			if got.Code != "authenticated" || got.Details["auth_scheme"] != "ntlm" || got.Details["shell_deleted"] != "" {
				t.Fatalf("got %+v", got)
			}
			if strings.Join(s.actions, ",") != "create,delete" {
				t.Fatalf("shell not created and deleted on the signed-in connection: %v", s.actions)
			}
			if tls != s.cbt {
				t.Fatalf("channel binding sent=%v over TLS=%v", s.cbt, tls)
			}
			got = checkWinRMFixture(t, r, `FIXTURE\fixture`, "wrong-password")
			if got.Code != "authentication_failed" || got.Authentication != Failed {
				t.Fatalf("wrong password: %+v", got)
			}
		})
	}
}

func TestWinRMDistinguishesPermissionServiceAndSchemes(t *testing.T) {
	cases := []struct {
		name   string
		server *ntlmWinRM
		want   string
	}{
		{"access-denied", &ntlmWinRM{accessDenied: true}, "permission_denied"},
		{"no-shell-id", &ntlmWinRM{noShell: true}, "protocol_error"},
		{"kerberos-only", &ntlmWinRM{offer: "Kerberos"}, "method_not_offered"},
		{"basic-only", &ntlmWinRM{basicOnly: true}, "authenticated"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			s := tc.server
			s.user, s.password, s.seal = "fixture", "fixture-password", true
			got := checkWinRMFixture(t, winrmFixture(t, s, false), "fixture", "fixture-password")
			if got.Code != tc.want {
				t.Fatalf("got %+v, want %s", got, tc.want)
			}
			if tc.want == "permission_denied" && (got.Authentication != Passed || !strings.Contains(got.Details["fault"], "Access is denied")) {
				t.Fatalf("permission: %+v", got)
			}
		})
	}
	// A Basic-only listener gets no password without the opt-in.
	s := &ntlmWinRM{user: "fixture", password: "fixture-password", basicOnly: true}
	r, server := winrmServer(t, s, true)
	r.Options = Options{}
	ca := filepath.Join(t.TempDir(), "ca.pem")
	if err := os.WriteFile(ca, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: server.Certificate().Raw}), 0600); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	got := checkWinRM(ctx, r, NewCredential(map[string]string{"username": "fixture", "password": "fixture-password", "tls_ca_file": ca}), DefaultConfig())
	if got.Code != "method_not_offered" || s.basic != "" {
		t.Fatalf("basic without opt-in: %+v sent=%q", got, s.basic)
	}
}

func TestWinRMNonWSManAndAnonymousEndpoints(t *testing.T) {
	for status, want := range map[int]string{http.StatusNotFound: "unexpected_service", http.StatusOK: "public_endpoint"} {
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(status) }))
		u, _ := url.Parse(server.URL)
		port, _ := strconv.Atoi(u.Port())
		got := checkWinRMFixture(t, Request{Kind: WinRM, Target: u.Hostname(), Port: port, Options: Options{AllowInsecure: true, TLSMode: "disable"}}, "fixture", "fixture-password")
		server.Close()
		if got.Code != want || got.Authentication == Passed {
			t.Fatalf("HTTP %d: got %+v, want %s", status, got, want)
		}
	}
}

func TestWinRMClosedPortIsAConnectFailure(t *testing.T) {
	listener, _ := net.Listen("tcp", "127.0.0.1:0")
	port := listener.Addr().(*net.TCPAddr).Port
	listener.Close()
	got := checkWinRMFixture(t, Request{Kind: WinRM, Target: "127.0.0.1", Port: port, Options: Options{AllowInsecure: true, TLSMode: "disable"}}, "fixture", "fixture-password")
	if got.Code != "connection_refused" || got.Details["step"] != "connect" {
		t.Fatalf("got %+v", got)
	}
}

// Ciphertext is arbitrary binary; framing must never parse it as text lines.
func TestWinRMSealedFramingRoundTripsBinary(t *testing.T) {
	for i := 0; i < 2000; i++ {
		signature, sealed := make([]byte, 16), make([]byte, 1+i%700)
		rand.Read(signature)
		rand.Read(sealed)
		gotSignature, gotSealed, err := sealedParts(sealedFrame(sealedProtocol, signature, sealed))
		if err != nil || !bytes.Equal(gotSignature, signature) || !bytes.Equal(gotSealed, sealed) {
			t.Fatalf("payload %d did not round-trip: %v", i, err)
		}
	}
	for _, bad := range []string{"", "--Encrypted Boundary--", "\tContent-Type: application/octet-stream\r\n\x10\x00\x00\x00"} {
		if _, _, err := sealedParts([]byte(bad)); err == nil {
			t.Fatalf("malformed frame %q accepted", bad)
		}
	}
}

func TestSNMPRealUDPReadAndSilentCommunity(t *testing.T) {
	for _, respond := range []bool{true, false} {
		t.Run(strconv.FormatBool(respond), func(t *testing.T) {
			conn, err := net.ListenPacket("udp", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			defer conn.Close()
			go func() {
				data := make([]byte, 65535)
				n, remote, e := conn.ReadFrom(data)
				if e != nil || !respond {
					return
				}
				packet, e := (&gosnmp.GoSNMP{}).SnmpDecodePacket(data[:n])
				if e != nil {
					return
				}
				packet.PDUType = gosnmp.GetResponse
				packet.Variables = []gosnmp.SnmpPDU{{Name: ".1.3.6.1.2.1.1.2.0", Type: gosnmp.ObjectIdentifier, Value: ".1.3.6.1.4.1.8072.3.2.10"}}
				encoded, e := packet.MarshalMsg()
				if e == nil {
					conn.WriteTo(encoded, remote)
				}
			}()
			host, p, _ := net.SplitHostPort(conn.LocalAddr().String())
			port, _ := strconv.Atoi(p)
			r := Request{Target: host, Port: port, Options: Options{SNMPVersion: "2c", AllowInsecure: true}}
			ctx, cancel := context.WithTimeout(context.Background(), 150*time.Millisecond)
			defer cancel()
			out := checkSNMP(ctx, r, NewCredential(map[string]string{"snmp_community": "fixture"}))
			if respond && out.Authentication != Passed {
				t.Fatalf("read: %+v", out)
			}
			if !respond && (out.Code != "timeout" || out.Authentication != Unknown) {
				t.Fatalf("silence: %+v", out)
			}
		})
	}
}

// snmpAgent verifies USM digests itself (RFC 3414), independently of the client.
type snmpAgent struct {
	community  string
	versions   []gosnmp.SnmpVersion // community versions answered
	user       string
	auth       gosnmp.SnmpV3AuthProtocol
	authPass   string
	priv       gosnmp.SnmpV3PrivProtocol
	privPass   string
	authzError bool
}

const agentEngineID = "\x80\x00\x1f\x88\x80fixture1"

func (a *snmpAgent) start(t *testing.T) Request {
	t.Helper()
	conn, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { conn.Close() })
	go func() {
		buf := make([]byte, 65535)
		for {
			n, remote, err := conn.ReadFrom(buf)
			if err != nil {
				return
			}
			if reply := a.handle(append([]byte(nil), buf[:n]...)); reply != nil {
				conn.WriteTo(reply, remote)
			}
		}
	}()
	host, port, _ := net.SplitHostPort(conn.LocalAddr().String())
	r := Request{Kind: SNMP, Target: host, Options: Options{AllowInsecure: true}}
	r.Port, _ = strconv.Atoi(port)
	return r
}

func (a *snmpAgent) handle(data []byte) []byte {
	if version := snmpVersionOf(data); version != 3 {
		packet, err := (&gosnmp.GoSNMP{}).SnmpDecodePacket(data)
		if err != nil || packet.Community != a.community {
			return nil
		}
		for _, v := range a.versions {
			if v == packet.Version {
				return a.response(packet, nil)
			}
		}
		return nil
	}
	agent := &gosnmp.UsmSecurityParameters{UserName: a.user, AuthenticationProtocol: a.auth, AuthenticationPassphrase: a.authPass, PrivacyProtocol: a.priv, PrivacyPassphrase: a.privPass,
		AuthoritativeEngineID: agentEngineID, AuthoritativeEngineBoots: 1, AuthoritativeEngineTime: uint32(time.Now().Unix() % 100000)}
	if agent.InitSecurityKeys() != nil {
		return nil
	}
	flags := gosnmp.NoAuthNoPriv
	if a.auth > gosnmp.NoAuth {
		flags = gosnmp.AuthNoPriv
	}
	if a.priv > gosnmp.NoPriv {
		flags = gosnmp.AuthPriv
	}
	decoder := &gosnmp.GoSNMP{Version: gosnmp.Version3, SecurityModel: gosnmp.UserSecurityModel, MsgFlags: flags, SecurityParameters: agent}
	request, err := decoder.SnmpDecodePacket(append([]byte(nil), data...))
	sent, _ := request.SecurityParameters.(*gosnmp.UsmSecurityParameters)
	report := func(oid string) []byte { return a.report(request, oid, nil) }
	switch {
	case sent == nil:
		return nil
	case sent.AuthoritativeEngineID == "":
		return report(".1.3.6.1.6.3.15.1.1.4.0") // unknownEngineIDs: discovery
	case sent.UserName != a.user:
		return report(".1.3.6.1.6.3.15.1.1.3.0")
	case request.MsgFlags&gosnmp.AuthNoPriv != 0 && !a.authentic(data, sent):
		return report(".1.3.6.1.6.3.15.1.1.5.0")
	case err != nil || len(request.Variables) != 1:
		// Sent authenticated: the agent knows the user and its auth key.
		return a.report(request, ".1.3.6.1.6.3.15.1.1.6.0", agent)
	}
	return a.response(request, agent)
}

func (a *snmpAgent) authentic(data []byte, sent *gosnmp.UsmSecurityParameters) bool {
	newHash := map[gosnmp.SnmpV3AuthProtocol]func() hash.Hash{gosnmp.MD5: md5.New, gosnmp.SHA: sha1.New, gosnmp.SHA224: sha256.New224, gosnmp.SHA256: sha256.New, gosnmp.SHA384: sha512.New384, gosnmp.SHA512: sha512.New}[a.auth]
	h := newHash()
	password := []byte(a.authPass)
	for i := 0; i < 1<<20; i += len(password) {
		h.Write(password[:min(len(password), 1<<20-i)])
	}
	ku := h.Sum(nil)
	h = newHash()
	h.Write(ku)
	h.Write([]byte(agentEngineID))
	h.Write(ku)
	key := h.Sum(nil)
	received := []byte(sent.AuthenticationParameters)
	at := bytes.Index(data, received)
	if len(received) == 0 || at < 0 {
		return false
	}
	zeroed := append([]byte(nil), data...)
	copy(zeroed[at:], make([]byte, len(received)))
	mac := hmac.New(newHash, key)
	mac.Write(zeroed)
	return hmac.Equal(mac.Sum(nil)[:len(received)], received)
}

func (a *snmpAgent) report(request *gosnmp.SnmpPacket, oid string, agent *gosnmp.UsmSecurityParameters) []byte {
	sent, _ := request.SecurityParameters.(*gosnmp.UsmSecurityParameters)
	reply := &gosnmp.SnmpPacket{Version: gosnmp.Version3, MsgFlags: gosnmp.NoAuthNoPriv, SecurityModel: gosnmp.UserSecurityModel, MsgID: request.MsgID, MsgMaxSize: 65507,
		ContextEngineID: agentEngineID, PDUType: gosnmp.Report, RequestID: request.RequestID,
		Variables:          []gosnmp.SnmpPDU{{Name: oid, Type: gosnmp.Counter32, Value: uint32(1)}},
		SecurityParameters: &gosnmp.UsmSecurityParameters{AuthoritativeEngineID: agentEngineID, AuthoritativeEngineBoots: 1, AuthoritativeEngineTime: uint32(time.Now().Unix() % 100000), UserName: sent.UserName}}
	if agent != nil {
		reply.MsgFlags = gosnmp.AuthNoPriv
		reply.SecurityParameters = agent.Copy()
	}
	out, _ := reply.MarshalMsg()
	return out
}

func (a *snmpAgent) response(request *gosnmp.SnmpPacket, agent *gosnmp.UsmSecurityParameters) []byte {
	reply := *request
	reply.PDUType = gosnmp.GetResponse
	reply.Variables = []gosnmp.SnmpPDU{{Name: ".1.3.6.1.2.1.1.2.0", Type: gosnmp.ObjectIdentifier, Value: ".1.3.6.1.4.1.8072.3.2.10"}}
	if a.authzError {
		reply.Error, reply.ErrorIndex = gosnmp.AuthorizationError, 1
	}
	if agent != nil {
		reply.MsgFlags &^= gosnmp.Reportable
		reply.ContextEngineID = agentEngineID
		sp := agent.Copy().(*gosnmp.UsmSecurityParameters)
		if sp.InitSecurityKeys() != nil || sp.InitPacket(&reply) != nil {
			return nil
		}
		reply.SecurityParameters = sp
	}
	out, err := reply.MarshalMsg()
	if err != nil {
		return nil
	}
	return out
}

func snmpVersionOf(data []byte) int {
	if len(data) < 2 || data[0] != 0x30 {
		return -1
	}
	at := 2
	if data[1]&0x80 != 0 {
		at += int(data[1] & 0x7f)
	}
	if len(data) < at+3 || data[at] != 0x02 || data[at+1] != 1 {
		return -1
	}
	return int(data[at+2])
}

func runSNMP(t *testing.T, r Request, fields map[string]string, budget time.Duration) Outcome {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), budget)
	defer cancel()
	return checkSNMPBounded(ctx, r, NewCredential(fields), DefaultConfig())
}

func TestSNMPCommunityVersionsAndFallback(t *testing.T) {
	v2c := (&snmpAgent{community: "fixture", versions: []gosnmp.SnmpVersion{gosnmp.Version2c}}).start(t)
	v1only := (&snmpAgent{community: "fixture", versions: []gosnmp.SnmpVersion{gosnmp.Version1}}).start(t)
	community := map[string]string{"snmp_community": "fixture"}
	for name, tc := range map[string]struct {
		r       Request
		version string
		want    string
		label   string
	}{
		"v2c-first":           {v2c, "2c/1", "read_access", "v2c"},
		"v1-fallback":         {v1only, "2c/1", "read_access", "v1"},
		"explicit-v1":         {v1only, "1", "read_access", "v1"},
		"explicit-v2c-is-v2c": {v1only, "2c", "timeout", "v2c"},
	} {
		t.Run(name, func(t *testing.T) {
			tc.r.Options.SNMPVersion = tc.version
			got := runSNMP(t, tc.r, community, 1500*time.Millisecond)
			if got.Code != tc.want || got.Details["snmp_version"] != tc.label {
				t.Fatalf("got %+v, want %s over %s", got, tc.want, tc.label)
			}
		})
	}
	wrong := v2c
	wrong.Options.SNMPVersion = "2c/1"
	if got := runSNMP(t, wrong, map[string]string{"snmp_community": "wrong"}, time.Second); got.Code != "timeout" || got.Authentication != Unknown {
		t.Fatalf("silence must stay inconclusive: %+v", got)
	}
}

func TestSNMPv3ReportsAndKeyExtensions(t *testing.T) {
	v3 := func(agent *snmpAgent, level, auth, priv string, fields map[string]string) Outcome {
		r := agent.start(t)
		r.Options.SNMPVersion, r.Options.SecurityLevel, r.Options.AuthProtocol, r.Options.PrivacyProtocol = "3", level, auth, priv
		return runSNMP(t, r, fields, 3*time.Second)
	}
	user := func(auth, priv string) map[string]string {
		return map[string]string{"username": "fixture", "snmp_auth_password": auth, "snmp_privacy_password": priv}
	}
	shaAES := func() *snmpAgent {
		return &snmpAgent{user: "fixture", auth: gosnmp.SHA, authPass: "fixture-auth", priv: gosnmp.AES, privPass: "fixture-priv"}
	}
	cases := []struct {
		name   string
		agent  *snmpAgent
		level  string
		auth   string
		priv   string
		fields map[string]string
		code   string
		report string
	}{
		{"authpriv", shaAES(), "authpriv", "SHA", "AES", user("fixture-auth", "fixture-priv"), "read_access", ""},
		{"wrong-auth", shaAES(), "authpriv", "SHA", "AES", user("wrong-auth", "fixture-priv"), "authentication_failed", "wrongdigest"},
		{"wrong-priv", shaAES(), "authpriv", "SHA", "AES", user("fixture-auth", "wrong-priv"), "authentication_failed", "decrypt"},
		{"unknown-user", shaAES(), "authpriv", "SHA", "AES", map[string]string{"username": "nobody", "snmp_auth_password": "fixture-auth", "snmp_privacy_password": "fixture-priv"}, "authentication_failed", "unknownuser"},
		{"sha224-authnopriv", &snmpAgent{user: "fixture", auth: gosnmp.SHA224, authPass: "fixture-auth"}, "authnopriv", "SHA224", "", user("fixture-auth", ""), "read_access", ""},
		{"noauth", &snmpAgent{user: "fixture"}, "noauthnopriv", "", "", map[string]string{"username": "fixture"}, "read_access", ""},
		{"aes256-blumenthal", &snmpAgent{user: "fixture", auth: gosnmp.SHA, authPass: "fixture-auth", priv: gosnmp.AES256, privPass: "fixture-priv"}, "authpriv", "SHA", "AES256", user("fixture-auth", "fixture-priv"), "read_access", ""},
		{"aes256-reeder", &snmpAgent{user: "fixture", auth: gosnmp.SHA, authPass: "fixture-auth", priv: gosnmp.AES256C, privPass: "fixture-priv"}, "authpriv", "SHA", "AES256", user("fixture-auth", "fixture-priv"), "read_access", ""},
		{"authorization-error", &snmpAgent{user: "fixture", auth: gosnmp.SHA, authPass: "fixture-auth", priv: gosnmp.AES, privPass: "fixture-priv", authzError: true}, "authpriv", "SHA", "AES", user("fixture-auth", "fixture-priv"), "permission_denied", ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := v3(tc.agent, tc.level, tc.auth, tc.priv, tc.fields)
			if got.Code != tc.code || got.Details["snmp_report"] != tc.report {
				t.Fatalf("got %+v, want %s %s", got, tc.code, tc.report)
			}
			if tc.name == "aes256-reeder" && got.Details["key_extension"] != "reeder" {
				t.Fatalf("Reeder device: %+v", got)
			}
			if tc.name == "authorization-error" && got.Authentication != Passed {
				t.Fatalf("an authorizationError reply still proves the credential: %+v", got)
			}
		})
	}
}

func TestSNMPClosedPort(t *testing.T) {
	conn, _ := net.ListenPacket("udp", "127.0.0.1:0")
	port := conn.LocalAddr().(*net.UDPAddr).Port
	conn.Close()
	r := Request{Kind: SNMP, Target: "127.0.0.1", Port: port, Options: Options{AllowInsecure: true, SNMPVersion: "2c"}}
	got := runSNMP(t, r, map[string]string{"snmp_community": "fixture"}, time.Second)
	if got.Code != "connection_refused" { // reportPortUnreachable
		t.Fatalf("got %+v, want connection_refused", got)
	}
}

func TestLDAPBindReadsWireResult(t *testing.T) {
	for _, resultCode := range []int64{0, 49, 50} {
		t.Run(strconv.FormatInt(resultCode, 10), func(t *testing.T) {
			listener, err := net.Listen("tcp", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			defer listener.Close()
			go func() {
				conn, e := listener.Accept()
				if e != nil {
					return
				}
				defer conn.Close()
				request, e := ber.ReadPacket(conn)
				if e != nil {
					return
				}
				message := ber.Encode(ber.ClassUniversal, ber.TypeConstructed, ber.TagSequence, nil, "")
				message.AppendChild(ber.NewInteger(ber.ClassUniversal, ber.TypePrimitive, ber.TagInteger, request.Children[0].Value, ""))
				response := ber.Encode(ber.ClassApplication, ber.TypeConstructed, 1, nil, "")
				response.AppendChild(ber.NewInteger(ber.ClassUniversal, ber.TypePrimitive, ber.TagEnumerated, resultCode, ""))
				response.AppendChild(ber.NewString(ber.ClassUniversal, ber.TypePrimitive, ber.TagOctetString, "", ""))
				response.AppendChild(ber.NewString(ber.ClassUniversal, ber.TypePrimitive, ber.TagOctetString, "", ""))
				message.AppendChild(response)
				conn.Write(message.Bytes())
				io.Copy(io.Discard, conn)
			}()
			host, p, _ := net.SplitHostPort(listener.Addr().String())
			port, _ := strconv.Atoi(p)
			r := Request{Target: host, Port: port, Options: Options{TLSMode: "disable", AllowInsecure: true}}
			ctx, cancel := context.WithTimeout(context.Background(), time.Second)
			defer cancel()
			got := checkLDAP(ctx, r, NewCredential(map[string]string{"username": "fixture", "password": "fixture-password"}), DefaultConfig())
			want := "authenticated"
			if resultCode == 49 {
				want = "authentication_failed"
			}
			if resultCode == 50 {
				want = "forbidden"
			}
			if got.Code != want {
				t.Fatalf("got %+v, want %s", got, want)
			}
		})
	}
}

func TestSMBStatusNeverConflatesAccessDeniedWithBadPassword(t *testing.T) {
	if got := smbFailure(&smb2.ResponseError{Code: 0xc000006d}, false); got.Authentication != Failed {
		t.Fatal(got)
	}
	if got := smbFailure(&smb2.ResponseError{Code: 0xc0000022}, false); got.Authentication != Unknown {
		t.Fatal(got)
	}
	if got := smbFailure(&smb2.ResponseError{Code: 0xc0000022}, true); got.Authentication != Passed || got.Authorization != Failed {
		t.Fatal(got)
	}
}

func TestPacketLimitsRejectLengthsBeforeBodyRead(t *testing.T) {
	for _, protocol := range []string{"smb", "ldap"} {
		left, right := net.Pipe()
		go func() {
			defer right.Close()
			if protocol == "smb" {
				right.Write([]byte{0, 1, 0, 0})
			} else {
				right.Write([]byte{0x30, 0x83, 1, 0, 0})
			}
		}()
		conn := &hostPacketConn{Conn: left, protocol: protocol, left: 1024}
		_, err := conn.Read(make([]byte, 4))
		left.Close()
		if !errors.Is(err, errHostResponseLimit) {
			t.Fatalf("%s: %v", protocol, err)
		}
	}
}

func TestWMIReadOnlyScriptWithMockedDCOM(t *testing.T) {
	if _, err := exec.LookPath("powershell.exe"); err != nil {
		t.Skip("Windows PowerShell unavailable")
	}
	for _, scenario := range []string{"accepted", "rejected", "denied"} {
		t.Run(scenario, func(t *testing.T) {
			prefix := `function New-CimSessionOption { param($Protocol) if($Protocol -ne 'Dcom'){throw 'bad protocol'}; 'DCOM' }
function New-CimSession { param($ComputerName,$Credential,$SessionOption,$OperationTimeoutSec) if($SessionOption -ne 'DCOM'){throw 'bad session'}; @{target=$ComputerName} }
function Remove-CimSession { param($session,$ErrorAction) }
function Get-CimInstance { param($ClassName,$CimSession,$OperationTimeoutSec) if(!$CimSession){throw 'local query'}; @{name='fixture'} }
`
			if scenario == "rejected" {
				prefix += `function Get-CimInstance {param($ClassName,$CimSession,$OperationTimeoutSec) throw (New-Object Runtime.InteropServices.COMException('private fixture text',[int]0x8007052e))}`
			}
			if scenario == "denied" {
				prefix += `function Get-CimInstance {param($ClassName,$CimSession,$OperationTimeoutSec) throw (New-Object Runtime.InteropServices.COMException('private fixture text',[int]0x80070005))}`
			}
			ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
			defer cancel()
			input, _ := json.Marshal(map[string]string{"target": "fixture.invalid", "username": "fixture", "password": "private fixture password"})
			command := exec.CommandContext(ctx, "powershell.exe", "-NoLogo", "-NoProfile", "-NonInteractive", "-EncodedCommand", encodedHostScript(prefix+"\n"+wmiCredentialScript))
			command.Stdin = bytes.NewReader(input)
			output, err := command.CombinedOutput()
			if err != nil {
				t.Fatalf("mock script: %v %s", err, output)
			}
			var got struct {
				Code string `json:"code"`
			}
			if json.Unmarshal(output, &got) != nil || got.Code != scenario {
				t.Fatalf("expected %s: %s", scenario, output)
			}
		})
	}
}

func TestVSphereLocalSimulatorLoginAndSessionRead(t *testing.T) {
	model := simulator.ESX()
	if err := model.Create(); err != nil {
		t.Fatal(err)
	}
	defer model.Remove()
	model.Service.TLS = &tls.Config{MinVersion: tls.VersionTLS12}
	// The simulator's DefaultLogin accepts every nonempty password. A distinct
	// configured login enables its actual username/password validation.
	model.Service.Listen = &url.URL{User: url.UserPassword("fixture-monitor", "fixture-password")}
	server := model.Service.NewServer()
	defer server.Close()
	ca := filepath.Join(t.TempDir(), "ca.pem")
	if err := os.WriteFile(ca, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: server.Certificate().Raw}), 0600); err != nil {
		t.Fatal(err)
	}
	password, _ := server.URL.User.Password()
	r := Request{Target: server.URL.Hostname(), Options: Options{Capability: "session"}}
	r.Port, _ = strconv.Atoi(server.URL.Port())
	c := NewCredential(map[string]string{"username": server.URL.User.Username(), "password": password, "tls_ca_file": ca})
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	got := checkVSphere(ctx, r, c, DefaultConfig())
	if got.Authentication != Passed || got.Authorization != Passed {
		t.Fatalf("session read: %+v", got)
	}
	c.fields["password"] = "wrong fixture password"
	got = checkVSphere(ctx, r, c, DefaultConfig())
	if got.Code != "authentication_failed" {
		t.Fatalf("bad password: %+v", got)
	}
}

func TestESXiLoginOverUnverifiedTLS(t *testing.T) {
	model := simulator.ESX()
	if err := model.Create(); err != nil {
		t.Fatal(err)
	}
	defer model.Remove()
	model.Service.TLS = &tls.Config{MinVersion: tls.VersionTLS12}
	model.Service.Listen = &url.URL{User: url.UserPassword("fixture-root", "fixture-password")}
	server := model.Service.NewServer()
	defer server.Close()

	run := func(port int, mode, password string, insecure bool) Outcome {
		r := Request{Kind: ESXi, Target: "127.0.0.1", Port: port, Options: Options{TLSMode: mode, AllowInsecure: insecure}}
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		return checkVSphere(ctx, r, NewCredential(map[string]string{"username": "fixture-root", "password": password}), DefaultConfig())
	}
	port, _ := strconv.Atoi(server.URL.Port())

	if got := run(port, "unverified", "fixture-password", true); got.Code != "authenticated" || got.Authentication != Passed {
		t.Fatalf("login: %+v", got)
	}
	got := run(port, "unverified", "wrong fixture password", true)
	if got.Code != "authentication_failed" || got.Details["fault"] == "" {
		t.Fatalf("wrong password must be a rejection with the fault: %+v", got)
	}
	if got := run(port, "", "fixture-password", true); got.Authentication == Passed || got.Code == "authentication_failed" {
		t.Fatalf("an untrusted certificate is not a credential verdict: %+v", got)
	}

	web := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		w.Write([]byte("<html>router login</html>"))
	}))
	defer web.Close()
	webPort, _ := strconv.Atoi(web.URL[len("https://127.0.0.1:"):])
	if got := run(webPort, "unverified", "fixture-password", true); got.Code != "unexpected_service" && got.Code != "protocol_error" {
		t.Fatalf("a web page is not vSphere: %+v", got)
	}

	closed, _ := net.Listen("tcp", "127.0.0.1:0")
	closedPort := closed.Addr().(*net.TCPAddr).Port
	closed.Close()
	if got := run(closedPort, "unverified", "fixture-password", true); got.Code != "connection_refused" || got.Details["step"] != "connect" {
		t.Fatalf("closed port: %+v", got)
	}
}

func TestUnverifiedTLSNeedsTheInsecureOptIn(t *testing.T) {
	r := Request{ID: "fixture", CredentialRef: "FIXTURE", Kind: ESXi, Target: "127.0.0.1", Options: Options{TLSMode: "unverified"}}
	if err := validateRequest(r); err == nil {
		t.Fatal("unverified TLS without AllowInsecure was accepted")
	}
	r.Options.AllowInsecure = true
	if err := validateRequest(r); err != nil {
		t.Fatalf("unverified TLS with AllowInsecure: %v", err)
	}
}

func TestVCenterLoginRequiresAVCenter(t *testing.T) {
	serve := func(model *simulator.Model) int {
		t.Helper()
		if err := model.Create(); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(model.Remove)
		model.Service.TLS = &tls.Config{MinVersion: tls.VersionTLS12}
		model.Service.Listen = &url.URL{User: url.UserPassword("administrator@vsphere.local", "fixture-password")}
		server := model.Service.NewServer()
		t.Cleanup(server.Close)
		port, _ := strconv.Atoi(server.URL.Port())
		return port
	}
	vcenter, esxi := serve(simulator.VPX()), serve(simulator.ESX())
	run := func(kind string, port int, config map[string]string) JobResult {
		t.Helper()
		results, err := RunJobs(context.Background(), []Job{{Kind: kind, Target: "127.0.0.1", Port: port, TimeoutMS: 5000, Config: config}}, nil)
		if err != nil || len(results) != 1 {
			t.Fatalf("%v, %d results", err, len(results))
		}
		return results[0]
	}
	config := map[string]string{"username": "administrator@vsphere.local", "password": "fixture-password"}

	got := run("vcenter", vcenter, config)
	if got.Status != "success" || got.Reason != "Signed in as administrator@vsphere.local" || got.Port != vcenter || got.Details["api_type"] != "VirtualCenter" {
		t.Fatalf("vCenter: %+v", got)
	}
	got = run("vcenter", esxi, config)
	if got.Status != "raw" || got.Stage != "http" || got.Code != "unexpected_service" ||
		got.Reason != "The address is a vSphere endpoint of type HostAgent (an ESXi host), not a vCenter Server; the password was not sent." {
		t.Fatalf("ESXi as vCenter: %+v", got)
	}
	// The esxi kind keeps its C++ behaviour: any vSphere endpoint.
	if got = run("esxi", vcenter, config); got.Status != "success" {
		t.Fatalf("vCenter as ESXi: %+v", got)
	}

	config["password"] = "wrong fixture password"
	if got = run("vcenter", vcenter, config); got.Status != "raw" || got.Stage != "login" || !got.Invalid || got.Category != "authentication" {
		t.Fatalf("wrong password: %+v", got)
	}
	if got = run("vcenter", vcenter, map[string]string{"username": "administrator@vsphere.local"}); got.Status != "invalid_credential" ||
		got.Reason != "The vCenter credential needs a username and a password." {
		t.Fatalf("no password: %+v", got)
	}
}

func TestWindowsConnectErrorsAreNamed(t *testing.T) {
	wrap := func(code syscall.Errno) error {
		return &net.OpError{Op: "dial", Net: "tcp", Err: &os.SyscallError{Syscall: "connectex", Err: code}}
	}
	for code, want := range map[syscall.Errno]string{wsaECONNREFUSED: "connection_refused", wsaEHOSTUNREACH: "host_unreachable", wsaENETUNREACH: "host_unreachable"} {
		if got := connectFailure(wrap(code)); got.Code != want || got.Details["step"] != "connect" {
			t.Fatalf("errno %d: %+v", code, got)
		}
	}
}
