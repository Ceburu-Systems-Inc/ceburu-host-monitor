package monitor

import (
	"context"
	"crypto/tls"
	"encoding/pem"
	"errors"
	"fmt"
	"net"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"testing"
	"time"

	ber "github.com/go-asn1-ber/asn1-ber"
	"github.com/miekg/dns"

	hm "github.com/Ceburu-Systems-Inc/ceburu-host-monitor"
	"github.com/Ceburu-Systems-Inc/ceburu-host-monitor/collectors"
	"github.com/Ceburu-Systems-Inc/ceburu-host-monitor/credtest"
	"github.com/Ceburu-Systems-Inc/ceburu-host-monitor/transport"
)

func TestSeventyPersistentFileChangesAndNoDuplicateChanges(t *testing.T) {
	dir := t.TempDir()
	paths := []string{}
	for i := 0; i < 100; i++ {
		p := filepath.Join(dir, fmt.Sprint(i))
		paths = append(paths, p)
		if i < 80 {
			if err := os.WriteFile(p, []byte("initial"), 0600); err != nil {
				t.Fatal(err)
			}
		}
	}
	cfg := hm.DefaultConfig()
	cfg.CollectorID = "fixture"
	cfg.Targets = []hm.Target{{ID: "fixture", OS: "windows", Transport: "local", Groups: []hm.Group{hm.Files}, Options: hm.TargetOptions{Files: paths}}}
	var last hm.Batch
	sink := hm.SinkFunc(func(_ context.Context, b hm.Batch) error { last = b; return nil })
	r, err := hm.New(cfg, collectors.Builtins(nil), sink)
	if err != nil {
		t.Fatal(err)
	}
	if err = r.RunOnce(context.Background()); err != nil {
		t.Fatal(err)
	}
	if last.Health.Partial {
		t.Fatal("missing watched paths are known absence, not read failure")
	}
	for i := 0; i < 30; i++ {
		if err = os.WriteFile(paths[i], []byte("changed"), 0600); err != nil {
			t.Fatal(err)
		}
	}
	for i := 30; i < 50; i++ {
		if err = os.Remove(paths[i]); err != nil {
			t.Fatal(err)
		}
	}
	for i := 80; i < 100; i++ {
		if err = os.WriteFile(paths[i], []byte("created"), 0600); err != nil {
			t.Fatal(err)
		}
	}
	if err = r.RunOnce(context.Background()); err != nil {
		t.Fatal(err)
	}
	if len(last.Changes) != 70 {
		t.Fatalf("captured %d of 70 persisted changes", len(last.Changes))
	}
	if err = r.RunOnce(context.Background()); err != nil {
		t.Fatal(err)
	}
	if len(last.Changes) != 0 {
		t.Fatal("duplicate unchanged events")
	}
	t.Log("captured all 70 controlled persistent changes; next poll emitted zero duplicates")
}

func TestScheduledLDAPRootDSE(t *testing.T) {
	certServer := httptest.NewTLSServer(nil)
	certificate := certServer.TLS.Certificates[0]
	ca := filepath.Join(t.TempDir(), "ca.pem")
	if err := os.WriteFile(ca, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: certificate.Certificate[0]}), 0600); err != nil {
		t.Fatal(err)
	}
	certServer.Close()
	for _, test := range []struct {
		name   string
		result int64
		code   string
	}{{"success", 0, ""}, {"permission", 50, "permission_denied"}} {
		t.Run(test.name, func(t *testing.T) {
			listener, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{Certificates: []tls.Certificate{certificate}})
			if err != nil {
				t.Fatal(err)
			}
			defer listener.Close()
			done := make(chan error, 1)
			go func() {
				conn, err := listener.Accept()
				if err != nil {
					done <- err
					return
				}
				defer conn.Close()
				conn.SetDeadline(time.Now().Add(3 * time.Second))
				for _, tag := range []ber.Tag{0, 3} {
					request, e := ber.ReadPacket(conn)
					if e != nil {
						done <- e
						return
					}
					op := request.Children[1]
					if op.Tag != tag || tag == 3 && (op.Children[0].Value != "" || op.Children[1].Value != int64(0)) {
						done <- errors.New("expected bind then RootDSE base search")
						return
					}
					send := func(operation *ber.Packet) error {
						msg := ber.NewSequence("")
						msg.AppendChild(request.Children[0])
						msg.AppendChild(operation)
						_, e := conn.Write(msg.Bytes())
						return e
					}
					code := int64(0)
					responseTag := ber.Tag(1)
					if tag == 3 {
						if test.result == 0 {
							entry := ber.Encode(ber.ClassApplication, ber.TypeConstructed, 4, nil, "")
							entry.AppendChild(ber.NewString(0, 0, ber.TagOctetString, "", ""))
							entry.AppendChild(ber.NewSequence(""))
							if e = send(entry); e != nil {
								done <- e
								return
							}
						}
						code = test.result
						responseTag = 5
					}
					response := ber.Encode(ber.ClassApplication, ber.TypeConstructed, responseTag, nil, "")
					response.AppendChild(ber.NewInteger(0, 0, ber.TagEnumerated, code, ""))
					for i := 0; i < 2; i++ {
						response.AppendChild(ber.NewString(0, 0, ber.TagOctetString, "", ""))
					}
					if e = send(response); e != nil {
						done <- e
						return
					}
				}
				done <- nil
			}()
			host, p, _ := net.SplitHostPort(listener.Addr().String())
			port, _ := strconv.Atoi(p)
			provider := credtest.CredentialsFunc(func(context.Context, string) (credtest.Credential, error) {
				return credtest.NewCredential(map[string]string{"username": "reader", "password": "fixture", "tls_ca_file": ca}), nil
			})
			ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
			defer cancel()
			result, err := ldapResponse(provider)(ctx, hm.Request{Target: hm.Target{Options: hm.TargetOptions{LDAP: &hm.LDAPOptions{Host: host, Port: port, CredentialRefs: []string{"directory"}}}}, MaxOutputBytes: 65536})
			listener.Close()
			if e := <-done; e != nil {
				t.Fatal(e)
			}
			if test.code == "" {
				if err != nil || len(result.Records) != 1 || result.Records[0].Metrics["response_time"].Unit != "ms" {
					t.Fatalf("result: %+v %v", result, err)
				}
			} else {
				var ce *hm.CollectionError
				if !errors.As(err, &ce) || ce.Code != test.code || len(result.Records) != 0 {
					t.Fatalf("failure: %+v %v", result, err)
				}
			}
		})
	}
}

func TestScheduledDNSSRV(t *testing.T) {
	socket, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ready := make(chan struct{})
	server := dns.Server{PacketConn: socket, NotifyStartedFunc: func() { close(ready) }, Handler: dns.HandlerFunc(func(w dns.ResponseWriter, q *dns.Msg) {
		r := new(dns.Msg).SetReply(q)
		if q.Question[0].Name == "_ldap._tcp.example.test." {
			r.Answer = []dns.RR{&dns.SRV{Hdr: dns.RR_Header{Name: q.Question[0].Name, Rrtype: dns.TypeSRV, Class: dns.ClassINET}, Target: "dc.example.test.", Port: 389}}
		} else {
			r.Rcode = dns.RcodeNameError
		}
		w.WriteMsg(r)
	})}
	go server.ActivateAndServe()
	<-ready
	defer server.Shutdown()
	port := socket.LocalAddr().(*net.UDPAddr).Port
	for _, name := range []string{"_ldap._tcp.example.test", "missing.example.test"} {
		req := hm.Request{Target: hm.Target{Options: hm.TargetOptions{DNS: &hm.DNSOptions{Server: "127.0.0.1", Port: port, Name: name, Type: "SRV"}}}}
		result, err := dnsResponse(context.Background(), req)
		if name == "missing.example.test" {
			if err == nil || len(result.Records) != 0 {
				t.Fatal("NXDOMAIN accepted")
			}
		} else if err != nil || len(result.Records) != 1 {
			t.Fatal(result, err)
		}
	}
}

func TestDNSRetriesTruncatedUDPOverTCP(t *testing.T) {
	tcp, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer tcp.Close()
	udp, err := net.ListenPacket("udp", tcp.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer udp.Close()
	for _, server := range []*dns.Server{{PacketConn: udp}, {Listener: tcp}} {
		ready := make(chan struct{})
		server.NotifyStartedFunc = func() { close(ready) }
		server.Handler = dns.HandlerFunc(func(w dns.ResponseWriter, q *dns.Msg) {
			r := new(dns.Msg).SetReply(q)
			if w.LocalAddr().Network() == "udp" {
				r.Truncated = true
			} else {
				r.Answer = []dns.RR{&dns.A{Hdr: dns.RR_Header{Name: q.Question[0].Name, Rrtype: dns.TypeA, Class: dns.ClassINET}, A: net.ParseIP("192.0.2.1")}}
			}
			w.WriteMsg(r)
		})
		go server.ActivateAndServe()
		<-ready
		defer server.Shutdown()
	}
	req := hm.Request{Target: hm.Target{Options: hm.TargetOptions{DNS: &hm.DNSOptions{Server: "127.0.0.1", Port: tcp.Addr().(*net.TCPAddr).Port, Name: "dc.example.test"}}}}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	result, err := dnsResponse(ctx, req)
	if err != nil || len(result.Records) != 1 {
		t.Fatal(result, err)
	}
}

// Every group this OS supports, polled once on this machine through the real collectors. Only
// failures that come from the machine itself (not admin, tool not installed) are tolerated.
func TestEveryLocalGroupPolls(t *testing.T) {
	if testing.Short() {
		t.Skip("slow: starts PowerShell or Python per group")
	}
	files := []string{filepath.Join(t.TempDir(), "probe.txt")}
	os.WriteFile(files[0], []byte("x"), 0600)
	cfg := hm.DefaultConfig()
	cfg.CollectorID = "test"
	cfg.Targets = []hm.Target{{ID: "here", OS: runtime.GOOS, Transport: "local", Options: hm.TargetOptions{Files: files}}}
	sink := hm.SinkFunc(func(context.Context, hm.Batch) error { return nil })
	credentials := transport.EnvCredentials{}
	runner, err := hm.New(cfg, Collectors(transport.New(credentials), credentials), sink)
	if err != nil {
		t.Fatal(err)
	}
	_ = runner.RunOnce(context.Background())
	tolerated := map[string]bool{"permission_denied": true, "dependency_missing": true}
	for _, s := range runner.Status() {
		switch {
		case s.ConsecutiveFailures == 0:
			t.Logf("%-16s ok   %4d ms  %d rows", s.Group, s.LastDurationMS, s.LastRecords)
		case tolerated[s.Code]:
			t.Logf("%-16s %s (this machine, not the collector)", s.Group, s.Code)
		default:
			t.Errorf("%s failed: %s %s", s.Group, s.Code, s.Message)
		}
	}
}
