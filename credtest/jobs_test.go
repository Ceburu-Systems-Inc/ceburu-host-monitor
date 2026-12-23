package credtest

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
)

func fixtureSSH(t *testing.T) int {
	t.Helper()
	return sshServer(t, &ssh.ServerConfig{PasswordCallback: func(c ssh.ConnMetadata, p []byte) (*ssh.Permissions, error) {
		if c.User() == "fixture" && string(p) == "fixture-password" {
			return nil, nil
		}
		return nil, errors.New("rejected")
	}}).Port
}

func TestRunJobsReturnsStructuredResultsInOrder(t *testing.T) {
	port := fixtureSSH(t)
	jobs := []Job{
		{ID: "ok", Kind: "ssh", Target: "127.0.0.1", Port: port, Config: map[string]string{"username": "fixture", "auth_method": "password", "password": "fixture-password"}},
		{ID: "bad", Kind: "ssh"},
		{ID: "unsupported", Kind: "vmware_api", Target: "127.0.0.1"},
		{ID: "wrong", Kind: "ssh", Target: "127.0.0.1", Port: port, Config: map[string]string{"username": "fixture", "auth_method": "password", "password": "wrong-password"}},
	}
	results, err := RunJobs(context.Background(), jobs, nil)
	if err != nil || len(results) != len(jobs) {
		t.Fatalf("%v, %d results", err, len(results))
	}
	want := []struct{ status, reason, category string }{
		{"success", "Signed in as fixture", "success"},
		{"error", "Bad request: target is required", "configuration"},
		{"not_supported", "Credentials of kind 'vmware_api' cannot be tested against an address.", "unsupported"},
		{"raw", "Permission denied (authentication failed)", "authentication"},
	}
	for i, w := range want {
		r := results[i]
		if r.ID != jobs[i].ID || r.Status != w.status || r.Reason != w.reason || r.Category != w.category || r.ExeVersion != CommandVersion {
			t.Fatalf("result %d: %+v", i, r)
		}
	}
	if _, err := RunJobs(context.Background(), []Job{{ID: "7", Kind: "x", Target: "a"}, {ID: "7", Kind: "x", Target: "b"}}, nil); err == nil {
		t.Fatal("duplicate ids must be refused")
	}
	if _, err := RunJobs(context.Background(), make([]Job, maxJobs+1), nil); err == nil {
		t.Fatal("an oversized batch must be refused")
	}
}

func TestRunJobsResolvesCredentialReferences(t *testing.T) {
	port := fixtureSSH(t)
	refs := CredentialsFunc(func(_ context.Context, ref string) (Credential, error) {
		if ref == "LINUX_MONITOR" {
			return NewCredential(map[string]string{"username": "fixture", "password": "fixture-password"}), nil
		}
		return Credential{}, errors.New("unknown")
	})
	// The reference supplies the secret; one in the request is ignored, never sent.
	config := map[string]string{"auth_method": "password", "password": "request-password"}
	jobs := []Job{
		{ID: "ref", Kind: "ssh", Target: "127.0.0.1", Port: port, CredentialRef: "LINUX_MONITOR", Config: config},
		{ID: "unknown", Kind: "ssh", Target: "127.0.0.1", Port: port, CredentialRef: "NOBODY", Config: config},
	}
	results, err := RunJobs(context.Background(), jobs, refs)
	if err != nil {
		t.Fatal(err)
	}
	if results[0].Status != "success" || results[0].Reason != "Signed in as fixture" {
		t.Fatalf("reference: %+v", results[0])
	}
	if results[1].Status != "invalid_credential" || !strings.Contains(results[1].Reason, `"NOBODY" could not be resolved`) {
		t.Fatalf("unknown reference: %+v", results[1])
	}
	if config["password"] != "request-password" {
		t.Fatal("the caller's config was changed")
	}
	results, _ = RunJobs(context.Background(), jobs[:1], nil)
	if results[0].Status != "invalid_credential" {
		t.Fatalf("no provider: %+v", results[0])
	}
}

func TestJobJSONReadsAsTheCommandDoes(t *testing.T) {
	var j Job
	if err := json.Unmarshal([]byte(`{"id":7,"kind":"snmp","target":"h","port":"161","timeout_ms":"0","use_ssl":"yes","credential_ref":"R","config":{"version":2,"community":"c"}}`), &j); err != nil {
		t.Fatal(err)
	}
	if j.ID != "7" || j.Port != 161 || j.TimeoutMS != minTimeoutMS || !j.UseSSL || j.CredentialRef != "R" || j.Config["version"] != "2" {
		t.Fatalf("%#v", j.Config)
	}
	if err := json.Unmarshal([]byte(`{"kind":"ssh","target":"h"}`), &j); err != nil || j.TimeoutMS != 0 {
		t.Fatalf("absent timeout: %v %d", err, j.TimeoutMS)
	}
	if err := json.Unmarshal([]byte(`[1]`), &j); err == nil {
		t.Fatal("a list is not a job")
	}
	j.Config = map[string]string{"password": "s3cret"}
	if text := fmt.Sprintf("%v %+v %#v %s", j, j, j, j); strings.Contains(text, "s3cret") {
		t.Fatalf("a printed job shows its secret: %s", text)
	}
}

func TestRunJobsEndsWithItsContext(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	results, err := RunJobs(ctx, []Job{{ID: "c", Kind: "ssh", Target: "127.0.0.1", Port: fixtureSSH(t), Config: map[string]string{"username": "fixture", "password": "fixture-password"}}}, nil)
	if err != nil || results[0].Stage != "local" || results[0].Reason != "credtest failed: The check was canceled." {
		t.Fatalf("%v %+v", err, results)
	}
}

func TestRecoveredTurnsAPanicIntoItsFallback(t *testing.T) {
	if got := recovered("fallback", func() string { panic("boom") }); got != "fallback" {
		t.Fatalf("got %q", got)
	}
	if got := recovered("fallback", func() string { return "value" }); got != "value" {
		t.Fatalf("got %q", got)
	}
}

func TestRunJobsTestsOneAccountAtATimePerDevice(t *testing.T) {
	var active, peak atomic.Int32
	r := sshServer(t, &ssh.ServerConfig{PasswordCallback: func(_ ssh.ConnMetadata, p []byte) (*ssh.Permissions, error) {
		now := active.Add(1)
		defer active.Add(-1)
		for {
			old := peak.Load()
			if now <= old || peak.CompareAndSwap(old, now) {
				break
			}
		}
		time.Sleep(100 * time.Millisecond)
		return nil, errors.New("rejected")
	}})
	var jobs []Job
	for i := range 4 {
		jobs = append(jobs, Job{ID: strconv.Itoa(i), Kind: "ssh", Target: "127.0.0.1", Port: r.Port, TimeoutMS: 5000,
			Config: map[string]string{"username": "fixture", "auth_method": "password", "password": "wrong"}})
	}
	results, err := RunJobs(context.Background(), jobs, nil)
	if err != nil || len(results) != len(jobs) {
		t.Fatalf("%v, %d results", err, len(results))
	}
	if peak.Load() != 1 {
		t.Fatalf("%d sign-ins for one account ran at once", peak.Load())
	}
}

func TestJobResultsMaskSecrets(t *testing.T) {
	r := JobResult{Status: "raw", Reason: "denied for s3cret-community and <s3cret-community>", Msg: "pin 42 rejected; 1420 ok", Details: map[string]string{"fault": "bad s3cret-community"}}
	got := r.finish(time.Now(), []string{"s3cret-community", "42"})
	if got.Reason != "denied for ******** and <********>" || got.Msg != "pin ******** rejected; 1420 ok" || got.Details["fault"] != "bad ********" {
		t.Fatalf("masking: %+v", got)
	}
	if r.Details["fault"] != "bad s3cret-community" {
		t.Fatal("finish changed the caller's details")
	}
	if got.ExeVersion != CommandVersion {
		t.Fatalf("exe_version: %+v", got)
	}
}
