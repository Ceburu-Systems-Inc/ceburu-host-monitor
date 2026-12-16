package credtest

import (
	"compress/gzip"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"io"
	"log"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestAPIEndpointRejectsCredentialsQueriesAndCrossHostPaths(t *testing.T) {
	for _, target := range []string{"https://user:password@example.test/", "https://example.test/?token=secret", "https://example.test/#fragment", "http://example.test/"} {
		if _, err := endpointURL(Request{Target: target}, ""); err == nil {
			t.Fatalf("accepted %q", target)
		}
	}
	for _, path := range []string{"https://other.example.test/", "//other.example.test/", "/read?token=secret", "/read\r\nX: bad"} {
		if _, err := endpointURL(Request{Target: "https://example.test"}, path); err == nil {
			t.Fatalf("accepted path %q", path)
		}
	}
	got, err := endpointURL(Request{Target: "example.test", Port: 8443}, "/api/read")
	if err != nil || got != "https://example.test:8443/api/read" {
		t.Fatalf("got %q %v", got, err)
	}
}

func TestHTTPPublicResponseDoesNotProveCredentials(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(http.StatusOK) }))
	defer server.Close()
	r := Request{Target: server.URL, Options: Options{AllowInsecure: true, AuthMethod: "bearer"}}
	out := httpProbes(DefaultConfig())[HTTP].Check(context.Background(), r, NewCredential(map[string]string{"token": "credential-secret"}))
	if out.Authentication == Passed || out.Code != "public_endpoint" {
		t.Fatalf("got %+v", out)
	}
}

func TestHTTPChallengeReadRedirectAndLimit(t *testing.T) {
	for _, tt := range []struct {
		name       string
		status     int
		body, code string
	}{
		{"accepted", 200, "ok", "read_access"},
		{"rejected", 401, "secret-reflection", "authentication_failed"},
		{"forbidden", 403, "denied", "forbidden"},
		{"redirect", 302, "redirect", "protocol_error"},
		{"limit", 200, strings.Repeat("x", 2048), "response_limit"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Header.Get("Authorization") == "" {
					w.WriteHeader(401)
					return
				}
				w.Header().Set("Location", "https://other.example.test/")
				w.WriteHeader(tt.status)
				_, _ = w.Write([]byte(tt.body))
			}))
			defer server.Close()
			cfg := DefaultConfig()
			cfg.MaxResponseBytes = 1024
			out := httpProbes(cfg)[HTTP].Check(context.Background(), Request{Target: server.URL, Options: Options{AllowInsecure: true, AuthMethod: "bearer"}}, NewCredential(map[string]string{"token": "credential-secret"}))
			if out.Code != tt.code {
				t.Fatalf("got %+v", out)
			}
		})
	}
}

func TestHTTPForbiddenSemantics(t *testing.T) {
	if got := httpFailure(403, false); got.Authentication != Unknown || got.Code != "forbidden" {
		t.Fatalf("got %+v", got)
	}
	if got := httpFailure(403, true); got.Authentication != Passed || got.Authorization != Failed {
		t.Fatalf("got %+v", got)
	}
	if got := httpFailure(401, true); got.Authentication != Passed || got.Authorization != Failed {
		t.Fatalf("got %+v", got)
	}
}

type apiFixtureTransport func(*http.Request) (*http.Response, error)

func (f apiFixtureTransport) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestAPIInternalQueryAndHeaderValidation(t *testing.T) {
	client := &apiClient{maxBytes: 1024, client: &http.Client{Transport: apiFixtureTransport(func(r *http.Request) (*http.Response, error) {
		if r.URL.Query().Get("api-version") != "2026-01-01" {
			t.Error("internal query was discarded")
		}
		return &http.Response{StatusCode: 200, Status: "200 OK", Header: make(http.Header), Body: io.NopCloser(strings.NewReader("{}"))}, nil
	})}}
	if status, _, err := client.request(context.Background(), "GET", "https://example.test/resource?api-version=2026-01-01", nil, nil); err != nil || status != 200 {
		t.Fatalf("status=%d err=%v", status, err)
	}
	for _, name := range []string{"X-Key\r\nInjected", "Bad(Name)", "Cookie"} {
		if _, _, err := client.request(context.Background(), "GET", "https://example.test/", http.Header{name: []string{"value"}}, nil); err == nil {
			t.Fatalf("accepted %q", name)
		}
	}
}

func TestOAuthAuthenticationAndProtectedRead(t *testing.T) {
	for _, status := range []int{200, 401, 403} {
		t.Run(http.StatusText(status), func(t *testing.T) {
			issuer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				user, password, ok := r.BasicAuth()
				if !ok || user != "client" || password != "test-client-secret" {
					w.WriteHeader(401)
					return
				}
				if r.Method != "POST" {
					t.Error("token request was not POST")
				}
				_ = r.ParseForm()
				if r.Form.Get("grant_type") != "client_credentials" || r.Form.Get("client_secret") != "" {
					t.Error("unexpected grant form")
				}
				w.Header().Set("Content-Type", "application/json")
				_, _ = w.Write([]byte(`{"access_token":"issued-fixture-token","token_type":"Bearer"}`))
			}))
			defer issuer.Close()
			resource := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Header.Get("Authorization") != "Bearer issued-fixture-token" {
					t.Error("missing issued token")
				}
				w.WriteHeader(status)
			}))
			defer resource.Close()
			out := httpProbes(DefaultConfig())[OAuth2].Check(context.Background(), Request{Target: resource.URL, Options: Options{AllowInsecure: true, TokenURL: issuer.URL}}, NewCredential(map[string]string{"client_id": "client", "client_secret": "test-client-secret"}))
			if out.Authentication != Passed {
				t.Fatalf("got %+v", out)
			}
			if status == 200 && out.Authorization != Passed || status != 200 && out.Authorization != Failed {
				t.Fatalf("got %+v", out)
			}
			encoded, _ := json.Marshal(out)
			if strings.Contains(string(encoded), "issued-fixture-token") || strings.Contains(string(encoded), "test-client-secret") {
				t.Fatal("secret in result")
			}
		})
	}
}

func TestOAuthPostAuthenticationAndAuthOnly(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = r.ParseForm()
		if r.Header.Get("Authorization") != "" || r.Form.Get("client_id") != "client" || r.Form.Get("client_secret") != "test-client-secret" {
			w.WriteHeader(401)
			return
		}
		_, _ = w.Write([]byte(`{"access_token":"fixture-token","token_type":"Bearer"}`))
	}))
	defer server.Close()
	out := httpProbes(DefaultConfig())[OAuth2].Check(context.Background(), Request{Target: server.URL, Options: Options{AllowInsecure: true, AuthMethod: "client_secret_post"}}, NewCredential(map[string]string{"client_id": "client", "client_secret": "test-client-secret"}))
	if out.Authentication != Passed || out.Authorization != Skipped {
		t.Fatalf("got %+v", out)
	}
}

func TestHTTPBoundsDecompressedResponseAndHeaders(t *testing.T) {
	for _, mode := range []string{"gzip", "headers"} {
		t.Run(mode, func(t *testing.T) {
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Header.Get("Authorization") == "" {
					w.WriteHeader(401)
					return
				}
				if mode == "headers" {
					w.Header().Set("X-Too-Large", strings.Repeat("x", 4096))
					w.WriteHeader(200)
					return
				}
				w.Header().Set("Content-Encoding", "gzip")
				writer := gzip.NewWriter(w)
				_, _ = writer.Write([]byte(strings.Repeat("x", 4096)))
				_ = writer.Close()
			}))
			defer server.Close()
			cfg := DefaultConfig()
			cfg.MaxResponseBytes = 1024
			out := httpProbes(cfg)[HTTP].Check(context.Background(), Request{Target: server.URL, Options: Options{AllowInsecure: true, AuthMethod: "bearer"}}, NewCredential(map[string]string{"token": "fixture-token"}))
			if out.Code != "response_limit" {
				t.Fatalf("got %+v", out)
			}
		})
	}
}

func TestVendorProtectedReadAndLogicalFailures(t *testing.T) {
	for _, tt := range []struct {
		kind                Kind
		header, value, body string
	}{
		{"netbox", "Authorization", "Token fixture-token", `{"count":0,"results":[]}`},
		{"meraki", "X-Cisco-Meraki-API-Key", "fixture-token", `[]`},
		{"mist", "Authorization", "Token fixture-token", `{"privileges":[]}`},
		{"fortinet", "Authorization", "Bearer fixture-token", `{"status":"success","results":{}}`},
		{"paloalto", "X-PAN-KEY", "fixture-token", `<response status="success"><result/></response>`},
	} {
		t.Run(string(tt.kind), func(t *testing.T) {
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Header.Get(tt.header) != tt.value {
					if tt.kind == "paloalto" {
						_, _ = w.Write([]byte(`<response status="error" code="403"><msg>invalid key</msg></response>`))
					} else {
						w.WriteHeader(401)
					}
					return
				}
				if strings.Contains(r.URL.RawQuery, "fixture-token") {
					t.Error("token in URL")
				}
				_, _ = w.Write([]byte(tt.body))
			}))
			defer server.Close()
			c := NewCredential(map[string]string{"token": "fixture-token", "api_key": "fixture-token"})
			out := httpProbes(DefaultConfig())[tt.kind].Check(context.Background(), Request{Kind: tt.kind, Target: server.URL, Options: Options{AllowInsecure: true}}, c)
			if out.Authentication != Passed || out.Authorization != Passed {
				t.Fatalf("got %+v", out)
			}
		})
	}
}

func TestHTTPMutualTLSRequiresClientCertificate(t *testing.T) {
	caPublic, caPrivate, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	ca := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "HTTP fixture CA"}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
	caDER, err := x509.CreateCertificate(rand.Reader, ca, ca, caPublic, caPrivate)
	if err != nil {
		t.Fatal(err)
	}
	ca, err = x509.ParseCertificate(caDER)
	if err != nil {
		t.Fatal(err)
	}
	createPair := func(serial int64, usage x509.ExtKeyUsage) ([]byte, []byte) {
		public, private, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		template := &x509.Certificate{SerialNumber: big.NewInt(serial), Subject: pkix.Name{CommonName: "HTTP fixture"}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{usage}, IPAddresses: []net.IP{net.ParseIP("127.0.0.1")}}
		cert, err := x509.CreateCertificate(rand.Reader, template, ca, public, caPrivate)
		if err != nil {
			t.Fatal(err)
		}
		key, err := x509.MarshalPKCS8PrivateKey(private)
		if err != nil {
			t.Fatal(err)
		}
		return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert}), pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: key})
	}
	serverCert, serverKey := createPair(2, x509.ExtKeyUsageServerAuth)
	clientCert, clientKey := createPair(3, x509.ExtKeyUsageClientAuth)
	pair, err := tls.X509KeyPair(serverCert, serverKey)
	if err != nil {
		t.Fatal(err)
	}
	roots := x509.NewCertPool()
	roots.AddCert(ca)
	directory := t.TempDir()
	fields := map[string]string{}
	for field, value := range map[string][]byte{"tls_ca_file": pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER}), "tls_cert_file": clientCert, "tls_key_file": clientKey} {
		path := filepath.Join(directory, field+".pem")
		if err := os.WriteFile(path, value, 0600); err != nil {
			t.Fatal(err)
		}
		fields[field] = path
	}
	for _, required := range []bool{true, false} {
		t.Run(strconvBool(required), func(t *testing.T) {
			server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(200) }))
			server.Config.ErrorLog = log.New(io.Discard, "", 0)
			server.TLS = &tls.Config{Certificates: []tls.Certificate{pair}, MinVersion: tls.VersionTLS12, ClientCAs: roots}
			if required {
				server.TLS.ClientAuth = tls.RequireAndVerifyClientCert
			}
			server.StartTLS()
			defer server.Close()
			out := httpProbes(DefaultConfig())[HTTP].Check(context.Background(), Request{Target: server.URL, Options: Options{AuthMethod: "mtls"}}, NewCredential(fields))
			if required {
				if out.Authentication != Passed {
					t.Fatalf("got %+v", out)
				}
			} else if out.Code != "public_endpoint" || out.Authentication == Passed {
				t.Fatalf("got %+v", out)
			}
		})
	}
}

func strconvBool(value bool) string {
	if value {
		return "required"
	}
	return "optional"
}
