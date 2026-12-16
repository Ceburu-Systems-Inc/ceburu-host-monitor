package credtest

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"encoding/json"
	"encoding/pem"
	"errors"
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
	"testing"
	"time"

	ber "github.com/go-asn1-ber/asn1-ber"
	"github.com/gosnmp/gosnmp"
	"github.com/hirochachacha/go-smb2"
	"github.com/masterzen/winrm/soap"
	"github.com/vmware/govmomi/simulator"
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

type hostFixtureTransport func(*http.Request) (*http.Response, error)

func (f hostFixtureTransport) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }
func TestWinRMAnonymousResponseAndUnrelatedCommandFailureStayUnknown(t *testing.T) {
	w := &hostWinRM{ctx: context.Background(), url: "https://fixture.invalid/wsman", c: NewCredential(map[string]string{"username": "fixture", "password": "private"}), max: 1024, auth: &hostHTTPAuth{}, client: &http.Client{Transport: hostFixtureTransport(func(*http.Request) (*http.Response, error) {
		return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader("<soap/>")), Header: make(http.Header)}, nil
	})}}
	if _, err := w.Post(nil, soap.NewMessage()); err == nil || w.last.Code != "public_endpoint" {
		t.Fatalf("anonymous service %+v %v", w.last, err)
	}
	got := permissionOutcome(errors.New("unrelated execution error"))
	if got.Authentication != Passed || got.Authorization != Unknown {
		t.Fatalf("execution error became permission denial: %+v", got)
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

func TestWinRMHTTPStatusAndTrustRemainDistinct(t *testing.T) {
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(http.StatusUnauthorized) }))
	defer server.Close()
	ca := filepath.Join(t.TempDir(), "ca.pem")
	if err := os.WriteFile(ca, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: server.Certificate().Raw}), 0600); err != nil {
		t.Fatal(err)
	}
	for _, trusted := range []bool{false, true} {
		c := NewCredential(map[string]string{"username": "fixture", "password": "fixture-password"})
		if trusted {
			c.fields["tls_ca_file"] = ca
		}
		config, err := tlsConfig(Request{Target: server.URL}, c)
		if err != nil {
			t.Fatal(err)
		}
		tr := &http.Transport{TLSClientConfig: config}
		ctx, cancel := context.WithTimeout(context.Background(), time.Second)
		w := &hostWinRM{ctx: ctx, url: server.URL, c: c, max: 1024, client: &http.Client{Transport: tr}}
		_, err = w.Post(nil, soap.NewMessage())
		cancel()
		tr.CloseIdleConnections()
		if err == nil {
			t.Fatal("rejection accepted")
		}
		want := "trust_failed"
		if trusted {
			want = "authentication_failed"
		}
		if w.last.Code != want {
			t.Fatalf("got %+v want %s", w.last, want)
		}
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
