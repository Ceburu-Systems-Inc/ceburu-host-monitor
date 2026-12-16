package inventory

import (
	"context"
	"encoding/json"
	"errors"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/go-ldap/ldap/v3"

	hostmonitor "github.com/Ceburu-Systems-Inc/ceburu-host-monitor"
	"github.com/Ceburu-Systems-Inc/ceburu-host-monitor/asset"
	"github.com/Ceburu-Systems-Inc/ceburu-host-monitor/credtest"
	"github.com/Ceburu-Systems-Inc/ceburu-host-monitor/discovery"
	"github.com/Ceburu-Systems-Inc/ceburu-host-monitor/transport"
)

type anonymousFixture struct{}

func (anonymousFixture) Run(context.Context, hostmonitor.Target, transport.Command, int) ([]byte, error) {
	return []byte("{\"ip\":\"192.0.2.4\",\"mac\":\"00:11:22:33:44:55\",\"device_type\":\"Workstation\"}\n[!] fixture diagnostic\n"), nil
}

func TestCoordinatorReusesCollectorsAndKeepsScannerDiagnostics(t *testing.T) {
	registry, _ := discovery.OpenRegistry(filepath.Join(t.TempDir(), "registry.json"), 20)
	var calls atomic.Int32
	collector := hostmonitor.CollectorFunc(func(_ context.Context, request hostmonitor.Request) (hostmonitor.Result, error) {
		calls.Add(1)
		attrs := map[string]any{"mac_address": "00:11:22:33:44:55"}
		if request.Group == hostmonitor.System {
			attrs = map[string]any{"asset_class": "domain_controller", "os": "windows", "hostname": "dc.example.test"}
		}
		return hostmonitor.Result{Records: []hostmonitor.Record{{ID: "host", Attributes: attrs}}}, nil
	})
	checker, err := credtest.New(credtest.DefaultConfig(), credtest.CredentialsFunc(func(context.Context, string) (credtest.Credential, error) {
		return credtest.NewCredential(map[string]string{"password": "fixture-secret"}), nil
	}), map[credtest.Kind]credtest.Probe{
		credtest.SSH: credtest.ProbeFunc(func(context.Context, credtest.Request, credtest.Credential) credtest.Outcome {
			return credtest.Outcome{Authentication: credtest.Passed, Authorization: credtest.Passed, Stage: credtest.Authorization, Code: "authorized"}
		}),
	})
	if err != nil {
		t.Fatal(err)
	}
	enrichment := Enrichment{Target: hostmonitor.Target{ID: "device-1", Address: "192.0.2.4", OS: "windows", Transport: "local"}, Identifiers: []asset.Identifier{id("ad_guid", "00112233-4455-6677-8899-aabbccddeeff", true)}, Groups: []hostmonitor.Group{hostmonitor.System, hostmonitor.Network}}
	scanner := Scanner{Discovery: &discovery.Scanner{Binary: "fixture", Executor: anonymousFixture{}}, Registry: registry, Checker: checker, Collectors: map[hostmonitor.Group]hostmonitor.Collector{hostmonitor.System: collector, hostmonitor.Network: collector}}
	plan := Plan{Namespace: "site", Anonymous: &discovery.ScanConfig{Targets: []string{"192.0.2.4"}}, Enrichments: []Enrichment{enrichment, enrichment}, Checks: []credtest.Request{{ID: "credential-1", Kind: credtest.SSH, Target: "192.0.2.4", CredentialRef: "fixture"}}}
	result, err := scanner.Scan(context.Background(), plan)
	if err != nil || len(result.Assets) != 1 || calls.Load() != 2 || len(result.Checks) != 1 {
		t.Fatalf("coordinator: %+v err=%v calls=%d", result, err, calls.Load())
	}
	if result.Assets[0].Class != asset.DomainController || !result.Assets[0].ClassEvidence.Authenticated || !result.Partial {
		t.Fatalf("source precedence/partial: %+v", result)
	}
	found := false
	for _, diagnostic := range result.Diagnostics {
		if strings.Contains(diagnostic.Message, "fixture diagnostic") {
			found = true
		}
	}
	if !found {
		t.Fatal("scanner diagnostic lost")
	}
	data, _ := json.Marshal(result)
	if strings.Contains(string(data), "fixture-secret") || strings.Contains(string(data), "credential_ref") {
		t.Fatal("credentials leaked into inventory")
	}
}

func TestCoordinatorBoundsWorkersAndPreservesCancellation(t *testing.T) {
	var active, peak atomic.Int32
	collector := hostmonitor.CollectorFunc(func(ctx context.Context, _ hostmonitor.Request) (hostmonitor.Result, error) {
		n := active.Add(1)
		defer active.Add(-1)
		for old := peak.Load(); n > old && !peak.CompareAndSwap(old, n); old = peak.Load() {
		}
		<-ctx.Done()
		return hostmonitor.Result{}, ctx.Err()
	})
	plan := Plan{Namespace: "site", Workers: 2, Timeout: 20 * time.Millisecond}
	for i := 0; i < 20; i++ {
		plan.Enrichments = append(plan.Enrichments, Enrichment{Target: hostmonitor.Target{ID: string(rune('A' + i)), Address: string(rune('A' + i)), OS: "linux", Transport: "local"}, Groups: []hostmonitor.Group{hostmonitor.System}})
	}
	result, err := (Scanner{Collectors: map[hostmonitor.Group]hostmonitor.Collector{hostmonitor.System: collector}}).Scan(context.Background(), plan)
	if !errors.Is(err, context.DeadlineExceeded) || !result.Partial || peak.Load() > 2 {
		t.Fatalf("cancellation/worker cap: peak=%d result=%+v err=%v", peak.Load(), result, err)
	}
}

type directoryFixture struct {
	results  []*ldap.SearchResult
	requests []*ldap.SearchRequest
}

func (f *directoryFixture) Search(request *ldap.SearchRequest) (*ldap.SearchResult, error) {
	f.requests = append(f.requests, request)
	if len(f.results) == 0 {
		return nil, errors.New("unexpected directory request")
	}
	result := f.results[0]
	f.results = f.results[1:]
	return result, nil
}

func computer(guid string) *ldap.Entry {
	return ldap.NewEntry("CN=DC,DC=example,DC=test", map[string][]string{
		"objectGUID": {guid}, "dNSHostName": {"dc.example.test"}, "operatingSystem": {"Windows Server 2022"}, "userAccountControl": {"8192"},
	})
}

func page(entries []*ldap.Entry, cookie string) *ldap.SearchResult {
	control := ldap.NewControlPaging(256)
	control.SetCookie([]byte(cookie))
	return &ldap.SearchResult{Entries: entries, Controls: []ldap.Control{control}}
}

func TestDirectoryRootDSEAndComputerPageUseAuthenticatedEvidence(t *testing.T) {
	fixture := &directoryFixture{results: []*ldap.SearchResult{
		{Entries: []*ldap.Entry{ldap.NewEntry("", map[string][]string{"defaultNamingContext": {"DC=example,DC=test"}})}},
		page([]*ldap.Entry{computer(string([]byte{0x33, 0x22, 0x11, 0, 0x55, 0x44, 0x77, 0x66, 0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff}))}, ""),
	}}
	rows, partial, err := readDirectory(context.Background(), Directory{ID: "ad", PageSize: 256}, fixture, 10)
	if err != nil || partial || len(rows) != 1 {
		t.Fatalf("directory: %+v %v %v", rows, partial, err)
	}
	if rows[0].Class != asset.DomainController || !rows[0].ClassEvidence.Authenticated || rows[0].Identifiers[0].Value != "00112233-4455-6677-8899-aabbccddeeff" {
		t.Fatalf("AD evidence: %+v", rows[0])
	}
	if len(fixture.requests) != 2 || fixture.requests[1].BaseDN != "DC=example,DC=test" || fixture.requests[1].Filter != "(objectCategory=computer)" {
		t.Fatal("computer search scope lost")
	}
	for _, attribute := range fixture.requests[1].Attributes {
		if attribute == "*" || attribute == "userPassword" || attribute == "unicodePwd" {
			t.Fatalf("unsafe attributes: %v", fixture.requests[1].Attributes)
		}
	}
}

func TestDirectoryRejectsInvalidRowsRepeatedCookiesAndCaps(t *testing.T) {
	valid := computer(string([]byte{0x33, 0x22, 0x11, 0, 0x55, 0x44, 0x77, 0x66, 0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff}))
	for _, test := range []struct {
		name  string
		pages []*ldap.SearchResult
		limit int
		want  error
	}{
		{"invalid GUID", []*ldap.SearchResult{page([]*ldap.Entry{computer("short")}, "")}, 10, nil},
		{"referral", []*ldap.SearchResult{{Controls: page(nil, "").Controls, Referrals: []string{"ldaps://another.example.test"}}}, 10, nil},
		{"cursor cycle", []*ldap.SearchResult{page([]*ldap.Entry{valid}, "repeat"), page(nil, "repeat")}, 10, nil},
		{"asset cap", []*ldap.SearchResult{page([]*ldap.Entry{valid}, "more")}, 1, ErrLimit},
	} {
		t.Run(test.name, func(t *testing.T) {
			_, partial, err := readDirectory(context.Background(), Directory{ID: "ad", BaseDN: "DC=example,DC=test", PageSize: 256}, &directoryFixture{results: test.pages}, test.limit)
			if err == nil || !partial || (test.want != nil && !errors.Is(err, test.want)) {
				t.Fatalf("accepted malformed/partial AD: partial=%v err=%v", partial, err)
			}
		})
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	fixture := &directoryFixture{}
	_, partial, err := readDirectory(ctx, Directory{ID: "ad", BaseDN: "DC=example,DC=test"}, fixture, 10)
	if !errors.Is(err, context.Canceled) || !partial || len(fixture.requests) > 0 {
		t.Fatal("canceled directory still queried")
	}
}
