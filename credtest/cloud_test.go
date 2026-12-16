package credtest

import (
	"context"
	"crypto"
	"crypto/hmac"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestCloudRequiresExplicitCredentials(t *testing.T) {
	for kind, probe := range cloudProbes(DefaultConfig()) {
		t.Run(string(kind), func(t *testing.T) {
			out := probe.Check(context.Background(), Request{Kind: kind, Target: "https://example.test"}, NewCredential(nil))
			if out.Code != "invalid_configuration" {
				t.Fatalf("got %+v", out)
			}
		})
	}
}

func verifyFixtureAWS(request *http.Request, body []byte, secret string) bool {
	authorization := strings.TrimPrefix(request.Header.Get("Authorization"), "AWS4-HMAC-SHA256 ")
	parts := strings.Split(authorization, ", ")
	if len(parts) != 3 {
		return false
	}
	credential := strings.TrimPrefix(parts[0], "Credential=")
	scope := strings.Split(credential, "/")
	if len(scope) != 5 || scope[0] != "fixture-key" {
		return false
	}
	signed := strings.TrimPrefix(parts[1], "SignedHeaders=")
	var canonical strings.Builder
	for _, header := range strings.Split(signed, ";") {
		value := request.Header.Get(header)
		if header == "host" {
			value = request.Host
		}
		canonical.WriteString(header + ":" + strings.Join(strings.Fields(value), " ") + "\n")
	}
	payload := sha256.Sum256(body)
	path := request.URL.EscapedPath()
	if path == "" {
		path = "/"
	}
	canonicalRequest := request.Method + "\n" + path + "\n" + request.URL.Query().Encode() + "\n" + canonical.String() + "\n" + signed + "\n" + hex.EncodeToString(payload[:])
	canonicalHash := sha256.Sum256([]byte(canonicalRequest))
	scopeString := strings.Join(scope[1:], "/")
	signingInput := "AWS4-HMAC-SHA256\n" + request.Header.Get("X-Amz-Date") + "\n" + scopeString + "\n" + hex.EncodeToString(canonicalHash[:])
	mac := func(key []byte, value string) []byte {
		digest := hmac.New(sha256.New, key)
		_, _ = digest.Write([]byte(value))
		return digest.Sum(nil)
	}
	key := mac([]byte("AWS4"+secret), scope[1])
	key = mac(key, scope[2])
	key = mac(key, scope[3])
	key = mac(key, scope[4])
	expected := hex.EncodeToString(mac(key, signingInput))
	return hmac.Equal([]byte(expected), []byte(strings.TrimPrefix(parts[2], "Signature=")))
}

const fixtureAWSIdentity = `<GetCallerIdentityResponse><GetCallerIdentityResult><Arn>arn:aws:iam::123456789012:user/fixture</Arn><Account>123456789012</Account><UserId>fixture-user</UserId></GetCallerIdentityResult></GetCallerIdentityResponse>`

func TestAWSRealSigningIdentityAndPermission(t *testing.T) {
	for _, mode := range []string{"identity", "metrics", "wrong_secret", "denied", "public", "malformed"} {
		t.Run(mode, func(t *testing.T) {
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				body, _ := io.ReadAll(r.Body)
				if mode == "public" {
					_, _ = io.WriteString(w, fixtureAWSIdentity)
					return
				}
				if r.Header.Get("Authorization") == "" {
					w.WriteHeader(403)
					_, _ = io.WriteString(w, `<ErrorResponse><Error><Code>MissingAuthenticationToken</Code></Error></ErrorResponse>`)
					return
				}
				if !verifyFixtureAWS(r, body, "fixture-secret") || r.Header.Get("X-Amz-Security-Token") != "fixture-session" {
					w.WriteHeader(403)
					_, _ = io.WriteString(w, `<ErrorResponse><Error><Code>SignatureDoesNotMatch</Code></Error></ErrorResponse>`)
					return
				}
				if r.URL.Path == "/metrics" {
					if mode == "denied" {
						w.WriteHeader(403)
						_, _ = io.WriteString(w, `<ErrorResponse><Error><Code>AccessDenied</Code></Error></ErrorResponse>`)
						return
					}
					_, _ = io.WriteString(w, `<ListMetricsResponse><ListMetricsResult><Metrics/></ListMetricsResult></ListMetricsResponse>`)
					return
				}
				if mode == "malformed" {
					_, _ = io.WriteString(w, `<GetCallerIdentityResponse/>`)
					return
				}
				_, _ = io.WriteString(w, fixtureAWSIdentity)
			}))
			defer server.Close()
			r := Request{Target: server.URL, Options: Options{AllowInsecure: true, Region: "us-east-1"}}
			if mode == "metrics" || mode == "denied" {
				r.Options.Capability = "metrics"
				r.Options.ResourceURL = server.URL + "/metrics"
			}
			secret := "fixture-secret"
			if mode == "wrong_secret" {
				secret = "incorrect-fixture-secret"
			}
			out := cloudProbes(DefaultConfig())[AWS].Check(context.Background(), r, NewCredential(map[string]string{"access_key_id": "fixture-key", "secret_access_key": secret, "session_token": "fixture-session"}))
			expected := map[string]string{"identity": "authenticated", "metrics": "read_access", "wrong_secret": "authentication_failed", "denied": "permission_denied", "public": "public_endpoint", "malformed": "protocol_error"}
			if out.Code != expected[mode] {
				t.Fatalf("got %+v", out)
			}
			if mode == "denied" && out.Authentication != Passed {
				t.Fatalf("lost accepted authentication: %+v", out)
			}
		})
	}
}

func TestAzureGrantAndScopedRead(t *testing.T) {
	for _, mode := range []string{"identity", "read", "denied", "invalid"} {
		t.Run(mode, func(t *testing.T) {
			issuer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				_ = r.ParseForm()
				if r.Form.Get("client_id") != "fixture-client" || r.Form.Get("client_secret") != "fixture-secret" || r.Form.Get("scope") != "https://management.azure.com/.default" {
					t.Error("incorrect Azure grant")
				}
				if mode == "invalid" {
					w.WriteHeader(401)
					_, _ = io.WriteString(w, `{"error":"invalid_client"}`)
					return
				}
				_, _ = io.WriteString(w, `{"access_token":"fixture-issued-token","token_type":"Bearer"}`)
			}))
			defer issuer.Close()
			resource := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Header.Get("Authorization") != "Bearer fixture-issued-token" || r.URL.Query().Get("api-version") == "" {
					t.Error("incorrect ARM request")
				}
				if mode == "denied" {
					w.WriteHeader(403)
					return
				}
				_, _ = io.WriteString(w, `{"value":[]}`)
			}))
			defer resource.Close()
			r := Request{Target: issuer.URL, Options: Options{TenantID: "fixture-tenant", TokenURL: issuer.URL, AllowInsecure: true}}
			if mode == "read" || mode == "denied" {
				r.Options.Capability = "read"
				r.Options.ResourceURL = resource.URL
			}
			out := cloudProbes(DefaultConfig())[Azure].Check(context.Background(), r, NewCredential(map[string]string{"client_id": "fixture-client", "client_secret": "fixture-secret"}))
			expected := map[string]string{"identity": "authenticated", "read": "read_access", "denied": "permission_denied", "invalid": "authentication_failed"}
			if out.Code != expected[mode] {
				t.Fatalf("got %+v", out)
			}
			if mode == "denied" && out.Authentication != Passed {
				t.Fatal("lost authenticated client")
			}
		})
	}
}

func fixtureServiceAccount(t *testing.T) (string, *rsa.PrivateKey) {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	source, _ := json.Marshal(map[string]string{"type": "service_account", "client_email": "fixture@example.test", "private_key_id": "fixture-key", "private_key": string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})), "project_id": "fixture-project", "token_uri": "https://untrusted-token-uri.example.test/ignored"})
	return string(source), key
}

func verifyFixtureAssertion(t *testing.T, assertion, endpoint string, key *rsa.PrivateKey) {
	t.Helper()
	parts := strings.Split(assertion, ".")
	if len(parts) != 3 {
		t.Fatal("invalid JWT segments")
	}
	signature, err := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil {
		t.Fatal(err)
	}
	digest := sha256.Sum256([]byte(parts[0] + "." + parts[1]))
	if rsa.VerifyPKCS1v15(&key.PublicKey, crypto.SHA256, digest[:], signature) != nil {
		t.Fatal("JWT signature was not valid")
	}
	claimsData, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		t.Fatal(err)
	}
	var claims struct {
		Issuer   string `json:"iss"`
		Audience string `json:"aud"`
		Scope    string `json:"scope"`
		Issued   int64  `json:"iat"`
		Expires  int64  `json:"exp"`
	}
	if json.Unmarshal(claimsData, &claims) != nil {
		t.Fatal("bad claims")
	}
	if claims.Issuer != "fixture@example.test" || claims.Audience != endpoint || claims.Expires-claims.Issued > 3600 || claims.Expires <= time.Now().Unix() || claims.Scope != "https://www.googleapis.com/auth/monitoring.read" {
		t.Fatalf("unexpected JWT claims %+v", claims)
	}
}

func TestServiceAccountJWTSignatureAndAudience(t *testing.T) {
	source, key := fixtureServiceAccount(t)
	endpoint := "https://oauth2.googleapis.com/token"
	assertion, project, err := serviceAccountAssertion(source, endpoint, "https://www.googleapis.com/auth/monitoring.read")
	if err != nil || project != "fixture-project" {
		t.Fatalf("project=%s error=%v", project, err)
	}
	verifyFixtureAssertion(t, assertion, endpoint, key)
}

func TestGCPJWTGrantAndPermission(t *testing.T) {
	source, key := fixtureServiceAccount(t)
	for _, denied := range []bool{false, true} {
		t.Run(map[bool]string{false: "allowed", true: "denied"}[denied], func(t *testing.T) {
			issuerEndpoint := ""
			issuer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				_ = r.ParseForm()
				if r.Form.Get("grant_type") != "urn:ietf:params:oauth:grant-type:jwt-bearer" {
					t.Error("wrong GCP grant")
				}
				verifyFixtureAssertion(t, r.Form.Get("assertion"), issuerEndpoint, key)
				_, _ = io.WriteString(w, `{"access_token":"fixture-issued-token","token_type":"Bearer"}`)
			}))
			defer issuer.Close()
			issuerEndpoint = issuer.URL
			resource := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Header.Get("Authorization") != "Bearer fixture-issued-token" || r.URL.Query().Get("pageSize") != "1" {
					t.Error("wrong GCP resource request")
				}
				if denied {
					w.WriteHeader(403)
					return
				}
				_, _ = io.WriteString(w, `{"resourceDescriptors":[]}`)
			}))
			defer resource.Close()
			out := cloudProbes(DefaultConfig())[GCP].Check(context.Background(), Request{Target: issuer.URL, Options: Options{TokenURL: issuer.URL, ResourceURL: resource.URL, Capability: "metrics", AllowInsecure: true}}, NewCredential(map[string]string{"service_account_json": source}))
			if out.Authentication != Passed || denied && out.Code != "permission_denied" || !denied && out.Code != "read_access" {
				t.Fatalf("got %+v", out)
			}
		})
	}
}

func TestGCPBearerPublicEndpointIsInconclusive(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { _, _ = io.WriteString(w, `{}`) }))
	defer server.Close()
	out := cloudProbes(DefaultConfig())[GCP].Check(context.Background(), Request{Target: server.URL, Options: Options{ResourceURL: server.URL, AllowInsecure: true}}, NewCredential(map[string]string{"token": "fixture-token"}))
	if out.Code != "public_endpoint" || out.Authentication == Passed {
		t.Fatalf("got %+v", out)
	}
}

func TestKubernetesIdentityAndPermission(t *testing.T) {
	for _, mode := range []string{"identity", "allowed", "denied", "public", "anonymous", "invalid", "malformed"} {
		t.Run(mode, func(t *testing.T) {
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Method != "POST" {
					t.Error("reviews must be POST")
				}
				if strings.HasSuffix(r.URL.Path, "selfsubjectaccessreviews") {
					var body struct {
						Spec struct {
							Resource map[string]string `json:"resourceAttributes"`
						} `json:"spec"`
					}
					_ = json.NewDecoder(r.Body).Decode(&body)
					if body.Spec.Resource["verb"] != "list" || body.Spec.Resource["resource"] != "nodes" {
						t.Error("wrong permission scope")
					}
					if mode == "denied" {
						_, _ = io.WriteString(w, `{"kind":"SelfSubjectAccessReview","status":{"allowed":false}}`)
					} else {
						_, _ = io.WriteString(w, `{"kind":"SelfSubjectAccessReview","status":{"allowed":true}}`)
					}
					return
				}
				if mode != "public" && r.Header.Get("Authorization") == "" {
					w.WriteHeader(401)
					return
				}
				if mode == "invalid" {
					w.WriteHeader(401)
					return
				}
				if mode == "malformed" {
					_, _ = io.WriteString(w, `{"kind":"SelfSubjectReview"}`)
					return
				}
				username := "fixture-monitor"
				if mode == "anonymous" {
					username = "system:anonymous"
				}
				_ = json.NewEncoder(w).Encode(map[string]any{"kind": "SelfSubjectReview", "status": map[string]any{"userInfo": map[string]string{"username": username}}})
			}))
			defer server.Close()
			r := Request{Target: server.URL, Options: Options{AllowInsecure: true}}
			if mode == "allowed" || mode == "denied" {
				r.Options.Capability = "nodes"
			}
			out := cloudProbes(DefaultConfig())[Kubernetes].Check(context.Background(), r, NewCredential(map[string]string{"token": "fixture-token"}))
			expected := map[string]string{"identity": "authenticated", "allowed": "read_access", "denied": "permission_denied", "public": "public_endpoint", "anonymous": "public_endpoint", "invalid": "authentication_failed", "malformed": "protocol_error"}
			if out.Code != expected[mode] {
				t.Fatalf("got %+v", out)
			}
		})
	}
}

func TestCloudTLSDefaultRejectsUntrustedServer(t *testing.T) {
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { _, _ = io.WriteString(w, fixtureAWSIdentity) }))
	defer server.Close()
	out := cloudProbes(DefaultConfig())[AWS].Check(context.Background(), Request{Target: server.URL}, NewCredential(map[string]string{"access_key_id": "fixture-key", "secret_access_key": "fixture-secret"}))
	if out.Code != "trust_failed" {
		t.Fatalf("got %+v", out)
	}
}

func TestCloudRedirectAndOversizeAreNotSuccess(t *testing.T) {
	for _, mode := range []string{"redirect", "oversize"} {
		t.Run(mode, func(t *testing.T) {
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Header.Get("Authorization") == "" {
					w.WriteHeader(403)
					return
				}
				if mode == "redirect" {
					w.Header().Set("Location", "https://redirect-target.example.test/")
					w.WriteHeader(302)
					return
				}
				_, _ = io.WriteString(w, strings.Repeat("x", 2048))
			}))
			defer server.Close()
			cfg := DefaultConfig()
			cfg.MaxResponseBytes = 1024
			out := cloudProbes(cfg)[AWS].Check(context.Background(), Request{Target: server.URL, Options: Options{AllowInsecure: true}}, NewCredential(map[string]string{"access_key_id": "fixture-key", "secret_access_key": "fixture-secret"}))
			expected := map[string]string{"redirect": "protocol_error", "oversize": "response_limit"}
			if out.Code != expected[mode] {
				t.Fatalf("got %+v", out)
			}
		})
	}
}

func TestAWSFailureClassification(t *testing.T) {
	for _, tt := range []struct {
		code   string
		auth   State
		result string
	}{
		{"InvalidClientTokenId", Failed, "authentication_failed"},
		{"ExpiredToken", Failed, "authentication_failed"},
		{"SignatureDoesNotMatch", Failed, "authentication_failed"},
		{"RequestTimeTooSkewed", Unknown, "invalid_configuration"},
		{"AccessDenied", Unknown, "forbidden"},
	} {
		out := awsFailure(403, []byte(`<ErrorResponse><Error><Code>`+tt.code+`</Code></Error></ErrorResponse>`), false)
		if out.Authentication != tt.auth || out.Code != tt.result {
			t.Fatalf("%s got %+v", tt.code, out)
		}
	}
}

func TestServiceAccountRejectsUntrustedKeyShapes(t *testing.T) {
	for _, source := range []string{`{}`, `{"type":"authorized_user","client_email":"x@example.test","private_key":"secret"}`, strings.Repeat("x", 1<<20)} {
		if _, _, err := serviceAccountAssertion(source, "https://oauth2.googleapis.com/token", "scope"); err == nil {
			t.Fatal("accepted invalid service account")
		}
	}
}
