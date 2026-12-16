package credtest

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func secrets() Credentials {
	return CredentialsFunc(func(context.Context, string) (Credential, error) {
		return NewCredential(map[string]string{"username": "fixture", "password": "TOP-SECRET"}), nil
	})
}
func TestCredentialsCannotEscapeSerializationOrFormatting(t *testing.T) {
	c := NewCredential(map[string]string{"password": "TOP-SECRET"})
	b, _ := json.Marshal(c)
	for _, s := range []string{string(b), fmt.Sprint(c), fmt.Sprintf("%#v", c)} {
		if strings.Contains(s, "TOP-SECRET") {
			t.Fatal("secret escaped")
		}
	}
}
func TestCheckerUsesExactProtocolAndRetainsPermissionDenial(t *testing.T) {
	probe := ProbeFunc(func(context.Context, Request, Credential) Outcome {
		return Outcome{Authentication: Passed, Authorization: Failed, Stage: Authorization, Code: "permission_denied", Message: "Read access denied"}
	})
	c, e := New(DefaultConfig(), secrets(), map[Kind]Probe{SSH: probe})
	if e != nil {
		t.Fatal(e)
	}
	r := c.Check(context.Background(), Request{ID: "one", Kind: SSH, Target: "host.example", CredentialRef: "HOST"})
	if r.Status != "partial" || r.Authentication != Passed || r.Authorization != Failed {
		t.Fatal(r)
	}
	r = c.Check(context.Background(), Request{ID: "two", Kind: "unknown", Target: "host.example", CredentialRef: "HOST"})
	if r.Code != "unsupported_protocol" {
		t.Fatal(r)
	}
}
func TestCheckerRejectsSecretsInURLAndMalformedConfiguration(t *testing.T) {
	c, _ := New(DefaultConfig(), secrets(), map[Kind]Probe{HTTP: ProbeFunc(func(context.Context, Request, Credential) Outcome {
		t.Fatal("invalid input reached probe")
		return Outcome{}
	})})
	for _, target := range []string{"https://user:password@host.example", "https://host.example?token=TOP-SECRET", "host\nname"} {
		r := c.Check(context.Background(), Request{ID: "bad", Kind: HTTP, Target: target, CredentialRef: "HTTP"})
		b, _ := json.Marshal(r)
		if r.Stage != Configuration || strings.Contains(string(b), "TOP-SECRET") || strings.Contains(string(b), "password") {
			t.Fatal(string(b))
		}
	}
}
func TestBatchBoundedParallelismAndCancellation(t *testing.T) {
	var active, peak atomic.Int32
	probe := ProbeFunc(func(ctx context.Context, _ Request, _ Credential) Outcome {
		n := active.Add(1)
		defer active.Add(-1)
		for old := peak.Load(); n > old && !peak.CompareAndSwap(old, n); old = peak.Load() {
		}
		select {
		case <-ctx.Done():
			return failure(Connectivity, "canceled")
		case <-time.After(time.Millisecond):
			return authenticated()
		}
	})
	cfg := DefaultConfig()
	cfg.Workers = 3
	c, _ := New(cfg, secrets(), map[Kind]Probe{SSH: probe})
	requests := make([]Request, 1000)
	for i := range requests {
		requests[i] = Request{ID: fmt.Sprint(i), Kind: SSH, Target: "host.example", CredentialRef: "HOST"}
	}
	results, e := c.CheckAll(context.Background(), requests)
	if e != nil || len(results) != 1000 || peak.Load() > 3 {
		t.Fatalf("results %d peak %d err %v", len(results), peak.Load(), e)
	}
	for i, r := range results {
		if r.ID != fmt.Sprint(i) || r.Status != "success" {
			t.Fatal(r)
		}
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	results, e = c.CheckAll(ctx, requests)
	if e != nil || len(results) != 1000 {
		t.Fatal(e)
	}
	for _, r := range results {
		if r.Status != "canceled" {
			t.Fatal(r)
		}
	}
}
func TestCheckerIsolatesProviderErrorsAndProbePanics(t *testing.T) {
	cfg := DefaultConfig()
	c, _ := New(cfg, CredentialsFunc(func(context.Context, string) (Credential, error) { return Credential{}, errors.New("TOP-SECRET") }), map[Kind]Probe{SSH: ProbeFunc(func(context.Context, Request, Credential) Outcome { panic("TOP-SECRET") })})
	req := Request{ID: "one", Kind: SSH, Target: "host.example", CredentialRef: "HOST"}
	r := c.Check(context.Background(), req)
	b, _ := json.Marshal(r)
	if r.Code != "credentials_unavailable" || strings.Contains(string(b), "TOP-SECRET") {
		t.Fatal(string(b))
	}
	c, _ = New(cfg, secrets(), map[Kind]Probe{SSH: ProbeFunc(func(context.Context, Request, Credential) Outcome { panic("TOP-SECRET") })})
	r = c.Check(context.Background(), req)
	if r.Code != "probe_panic" {
		t.Fatal(r)
	}
}

func TestYAMLAndTypedCredentialConfiguration(t *testing.T) {
	example := `workers: 4
timeout: 15s
checks:
  - {id: linux-host, kind: ssh, target: 192.0.2.10, credential_ref: LINUX_MONITOR, options: {capability: host}}
  - {id: aws-identity, kind: aws, target: "https://sts.amazonaws.com", credential_ref: AWS_MONITOR, options: {region: us-east-1}}
  - {id: azure-identity, kind: azure, target: "https://management.azure.com", credential_ref: AZURE_MONITOR, options: {tenant_id: tenant}}
  - {id: gcp-monitoring, kind: gcp, target: "https://monitoring.googleapis.com", credential_ref: GCP_MONITOR, options: {project_id: project, capability: metrics}}
  - {id: kubernetes-nodes, kind: kubernetes, target: "https://kubernetes.example.test:6443", credential_ref: KUBERNETES_MONITOR, options: {capability: nodes}}
`
	config, requests, err := LoadConfig(strings.NewReader(example))
	if err != nil {
		t.Fatal(err)
	}
	if config.Workers != 4 || config.Timeout != 15*time.Second || len(requests) != 5 {
		t.Fatalf("example configuration: %+v", config)
	}
	checker, err := NewDefault(config, EnvCredentials{})
	if err != nil {
		t.Fatal(err)
	}
	for _, request := range requests {
		if err := validateRequest(request); err != nil {
			t.Fatalf("%s: %v", request.ID, err)
		}
		if checker.probes[request.Kind] == nil {
			t.Fatalf("unsupported example kind: %s", request.Kind)
		}
	}
	if _, err := NewDefault(DefaultConfig(), EnvCredentials{}); err != nil {
		t.Fatalf("typed configuration needs no file: %v", err)
	}
}

func TestCredentialConfigurationRejectsRawSecretsAndAmbiguity(t *testing.T) {
	for _, source := range []string{
		"workers: 1\nworkers: 2\n",
		"timeout: 15\n",
		"checks:\n  - id: one\n    kind: ssh\n    target: host\n    credential_ref: HOST\n    password: secret\n",
		"checks: &checks []\nextra: *checks\n",
	} {
		if _, _, err := LoadConfig(strings.NewReader(source)); err == nil {
			t.Fatal("accepted ambiguous configuration or inline credential")
		}
	}
}
