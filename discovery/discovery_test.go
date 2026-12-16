package discovery

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	hostmonitor "github.com/Ceburu-Systems-Inc/ceburu-host-monitor"
	"github.com/Ceburu-Systems-Inc/ceburu-host-monitor/transport"
)

type fixtureExecutor struct {
	command transport.Command
	data    []byte
	err     error
	wait    bool
}

func (e *fixtureExecutor) Run(ctx context.Context, _ hostmonitor.Target, cmd transport.Command, _ int) ([]byte, error) {
	e.command = cmd
	if e.wait {
		<-ctx.Done()
		return nil, ctx.Err()
	}
	return e.data, e.err
}

const fixture = `{"ip":"192.0.2.8","mac":"00:11:22:33:44:55","mac_scope":"local-l2","hostname":"printer","dns_name":"printer.example","device_type":"Printer","device_type_confidence":80,"open_ports":[631,9100],"services":{"631":"IPP"},"banners":{},"http_titles":{},"ttl":64,"last_seen":"2026-11-19T10:00:00Z","upnp_info":{"friendly_name":"Printer","manufacturer":"Example","model":"P1"}}` + "\n"

func TestActualNDJSONAndDiagnostics(t *testing.T) {
	result, err := ParseNDJSON([]byte(fixture+"[!] scan ended: deadline exceeded\n"), 10, 8192)
	if err != nil {
		t.Fatal(err)
	}
	if len(result.Devices) != 1 || len(result.Diagnostics) != 1 || !result.Partial {
		t.Fatalf("%+v", result)
	}
	if result.Devices[0].Device.Services["631"] != "IPP" || len(result.Devices[0].Raw) == 0 {
		t.Fatal("lost source fields")
	}
}

func TestEachObservationHasUniqueEphemeralID(t *testing.T) {
	input := []byte(fixture + strings.ReplaceAll(fixture, "192.0.2.8", "192.0.2.9"))
	first, err := ParseNDJSON(input, 10, 8192)
	if err != nil {
		t.Fatal(err)
	}
	second, err := ParseNDJSON(input, 10, 8192)
	if err != nil {
		t.Fatal(err)
	}
	seen := map[string]bool{}
	for _, result := range []ScanResult{first, second} {
		for _, row := range result.Devices {
			if !validUUID(row.ID) || seen[row.ID] {
				t.Fatalf("missing/repeated observation ID %q", row.ID)
			}
			seen[row.ID] = true
			if row.Identity.ID != "" {
				t.Fatal("observation fabricated stable device identity")
			}
		}
	}
}
func TestLimitsAreErrorsNotSilentTruncation(t *testing.T) {
	result, err := ParseNDJSON([]byte(fixture+strings.ReplaceAll(fixture, "192.0.2.8", "192.0.2.9")), 1, 8192)
	if !errors.Is(err, ErrLimit) || len(result.Devices) != 1 || !result.Partial {
		t.Fatalf("%+v %v", result, err)
	}
	_, err = ParseNDJSON([]byte(fixture), 10, 20)
	if !errors.Is(err, ErrLimit) {
		t.Fatal(err)
	}
}
func TestValidationRejectsMaliciousAndOversizedTargets(t *testing.T) {
	for _, target := range []string{"192.0.2.1; touch /tmp/pwned", "-output=file=x", "0.0.0.0/0", "2001:db8::/64", "192.0.2.1,198.51.100.1"} {
		cfg := ScanConfig{Targets: []string{target}, MaxTargets: 100}
		if _, err := cfg.command("scanner"); err == nil {
			t.Errorf("accepted %s", target)
		}
	}
}
func TestScannerUsesExactFlagsAndContext(t *testing.T) {
	e := &fixtureExecutor{data: []byte(fixture)}
	s := Scanner{Binary: "scanner.exe", Executor: e}
	result, err := s.Scan(context.Background(), ScanConfig{Targets: []string{"192.0.2.0/24"}, Ports: []int{443, 631}, Timeout: time.Second})
	if err != nil || len(result.Devices) != 1 {
		t.Fatalf("%+v %v", result, err)
	}
	args := strings.Join(e.command.Args, " ")
	if !strings.Contains(args, "-output json") || strings.Contains(args, "file=") {
		t.Fatal(args)
	}
	e.wait = true
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	_, err = s.Scan(ctx, ScanConfig{Targets: []string{"192.0.2.8"}})
	if !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
}
func TestRegistrySurvivesDHCPAndRestart(t *testing.T) {
	path := filepath.Join(t.TempDir(), "registry.json")
	r, err := OpenRegistry(path, 100)
	if err != nil {
		t.Fatal(err)
	}
	d := Device{IP: "192.0.2.8", MAC: "00:11:22:33:44:55"}
	first, err := r.Resolve("site-a", d)
	if err != nil || first.ID == "" || first.Proof {
		t.Fatalf("%+v %v", first, err)
	}
	d.IP = "192.0.2.99"
	r2, _ := OpenRegistry(path, 100)
	second, err := r2.Resolve("site-a", d)
	if err != nil || first.ID != second.ID {
		t.Fatalf("%+v %v", second, err)
	}
	third, _ := r2.Resolve("site-b", d)
	if first.ID == third.ID {
		t.Fatal("cross-site identity merged")
	}
	info, _ := os.Stat(path)
	if runtime.GOOS != "windows" && info.Mode().Perm()&0077 != 0 {
		t.Fatalf("registry permissions %v", info.Mode())
	}
}
func TestUnknownAndRandomMACNeverPretendStable(t *testing.T) {
	r, _ := OpenRegistry(filepath.Join(t.TempDir(), "r.json"), 100)
	for _, d := range []Device{{IP: "192.0.2.1", Hostname: "same"}, {IP: "192.0.2.2", MAC: "02:11:22:33:44:55"}, {IP: "192.0.2.3", MAC: "00:00:00:00:00:00"}} {
		got, err := r.Resolve("site", d)
		if err != nil || got.ID != "" || got.Status != "unresolved" {
			t.Fatalf("%+v %v", got, err)
		}
	}
}
func TestDuplicateMACIsPersistentlyAmbiguous(t *testing.T) {
	path := filepath.Join(t.TempDir(), "r.json")
	r, _ := OpenRegistry(path, 100)
	devices := []Device{{IP: "192.0.2.1", MAC: "00:11:22:33:44:55"}, {IP: "192.0.2.2", MAC: "00:11:22:33:44:55"}}
	ids, err := r.ResolveBatch("site", devices)
	if !errors.Is(err, ErrAmbiguous) || ids[0].ID != "" || ids[1].ID != "" {
		t.Fatalf("%+v %v", ids, err)
	}
	r2, _ := OpenRegistry(path, 100)
	_, err = r2.Resolve("site", devices[0])
	if !errors.Is(err, ErrAmbiguous) {
		t.Fatal(err)
	}
}
func TestConflictingSerialCannotMergeMachines(t *testing.T) {
	r, _ := OpenRegistry(filepath.Join(t.TempDir(), "r.json"), 100)
	a := Device{MAC: "00:11:22:33:44:55", Manufacturer: "Example", SerialNumber: "SERIAL-A"}
	first, err := r.Resolve("site", a)
	if err != nil {
		t.Fatal(err)
	}
	a.SerialNumber = "SERIAL-B"
	second, err := r.Resolve("site", a)
	if !errors.Is(err, ErrAmbiguous) || first.ID == second.ID {
		t.Fatalf("merged serials %+v %v", second, err)
	}
	got, err := r.Resolve("site", Device{MAC: a.MAC})
	if !errors.Is(err, ErrAmbiguous) || got.ID != "" {
		t.Fatalf("ambiguous MAC reused %+v %v", got, err)
	}
}
func TestProvidedUntrustedIDIsExposedNotUsed(t *testing.T) {
	r, _ := OpenRegistry(filepath.Join(t.TempDir(), "r.json"), 100)
	got, err := r.Resolve("site", Device{IP: "192.0.2.1", DeviceID: "external-claim"})
	if err != nil || got.ID != "" || got.ProvidedID != "external-claim" {
		t.Fatalf("%+v %v", got, err)
	}
}

type processFixtureExecutor struct{ mode string }

func (e processFixtureExecutor) Run(ctx context.Context, _ hostmonitor.Target, command transport.Command, max int) ([]byte, error) {
	return transport.New(nil).Run(ctx, hostmonitor.Target{Transport: "local"}, transport.Command{Program: os.Args[0], Args: append([]string{"-test.run=TestScannerChildProcess", "--", e.mode}, command.Args...)}, max)
}

func TestScannerChildProcess(t *testing.T) {
	separator := -1
	for i, arg := range os.Args {
		if arg == "--" {
			separator = i
			break
		}
	}
	if separator < 0 {
		return
	}
	switch os.Args[separator+1] {
	case "normal":
		fmt.Fprint(os.Stdout, fixture)
		fmt.Fprintln(os.Stderr, "[!] scan ended: fixture timeout")
	case "flood":
		fmt.Fprint(os.Stdout, fixture)
		fmt.Fprint(os.Stdout, strings.Repeat("x", 32768))
	case "wait":
		time.Sleep(30 * time.Second)
	default:
		os.Exit(2)
	}
	os.Exit(0)
}

func TestScannerRealSubprocessBoundaryUsesOnlyFixture(t *testing.T) {
	scanner := Scanner{Binary: "fixture-only", Executor: processFixtureExecutor{"normal"}}
	result, err := scanner.Scan(context.Background(), ScanConfig{Targets: []string{"192.0.2.8"}, Timeout: 5 * time.Second})
	if err != nil || len(result.Devices) != 1 || len(result.Diagnostics) < 2 || !result.Partial {
		t.Fatalf("%+v %v", result, err)
	}
	scanner.Executor = processFixtureExecutor{"flood"}
	result, err = scanner.Scan(context.Background(), ScanConfig{Targets: []string{"192.0.2.8"}, Timeout: 5 * time.Second, MaxOutputBytes: 1024})
	if !errors.Is(err, ErrLimit) || !result.Partial {
		t.Fatalf("output overflow lost: %+v %v", result, err)
	}
	scanner.Executor = processFixtureExecutor{"wait"}
	started := time.Now()
	_, err = scanner.Scan(context.Background(), ScanConfig{Targets: []string{"192.0.2.8"}, Timeout: 100 * time.Millisecond})
	if !errors.Is(err, context.DeadlineExceeded) || time.Since(started) > 5*time.Second {
		t.Fatalf("cancellation failed: %v", err)
	}
}

func TestRegistryLimitDoesNotReplaceCommittedIDs(t *testing.T) {
	path := filepath.Join(t.TempDir(), "registry.json")
	registry, _ := OpenRegistry(path, 1)
	first, err := registry.Resolve("site", Device{MAC: "00:11:22:33:44:55"})
	if err != nil {
		t.Fatal(err)
	}
	_, err = registry.Resolve("site", Device{MAC: "00:11:22:33:44:66"})
	if !errors.Is(err, ErrLimit) {
		t.Fatal(err)
	}
	reopened, _ := OpenRegistry(path, 1)
	again, err := reopened.Resolve("site", Device{MAC: "00:11:22:33:44:55"})
	if err != nil || again.ID != first.ID {
		t.Fatalf("%+v %v", again, err)
	}
}

func TestRegistryRejectsCorruptionAndLockConflicts(t *testing.T) {
	path := filepath.Join(t.TempDir(), "registry.json")
	unlock, err := lockRegistry(path + ".lock")
	if err != nil {
		t.Fatal(err)
	}
	second, err := lockRegistry(path + ".lock")
	if err == nil {
		second()
		t.Fatal("simultaneous writer admitted")
	}
	unlock()
	if err = os.WriteFile(path, []byte(`{"version":99,"scopes":{}}`), 0600); err != nil {
		t.Fatal(err)
	}
	registry, _ := OpenRegistry(path, 10)
	_, err = registry.Resolve("site", Device{MAC: "00:11:22:33:44:55"})
	if err == nil {
		t.Fatal("corrupt registry silently reset")
	}
}

func TestSerialComponentBoundariesCannotCollide(t *testing.T) {
	registry, _ := OpenRegistry(filepath.Join(t.TempDir(), "registry.json"), 10)
	first, err := registry.Resolve("site", Device{Manufacturer: "Example:part", SerialNumber: "SERIAL"})
	if err != nil {
		t.Fatal(err)
	}
	second, err := registry.Resolve("site", Device{Manufacturer: "Example", SerialNumber: "part:SERIAL"})
	if err != nil || first.ID == second.ID {
		t.Fatalf("serial component collision %+v %v", second, err)
	}
}

func TestDuplicateSerialObservationsAreAmbiguous(t *testing.T) {
	registry, _ := OpenRegistry(filepath.Join(t.TempDir(), "registry.json"), 10)
	result, err := registry.ResolveBatch("site", []Device{{IP: "192.0.2.1", Manufacturer: "Example", SerialNumber: "SERIAL-A"}, {IP: "192.0.2.2", Manufacturer: "Example", SerialNumber: "SERIAL-A"}})
	if !errors.Is(err, ErrAmbiguous) || result[0].ID != "" || result[1].ID != "" {
		t.Fatalf("serial observations merged %+v %v", result, err)
	}
}

func TestBlockedSerialAndConflictingMACCannotMintOrphanIdentity(t *testing.T) {
	registry, _ := OpenRegistry(filepath.Join(t.TempDir(), "registry.json"), 10)
	devices := []Device{{TrustedID: "a", Manufacturer: "Example", SerialNumber: "SERIAL-A", MAC: "00:11:22:33:44:55"}, {TrustedID: "b", Manufacturer: "Example", SerialNumber: "SERIAL-B", MAC: "00:11:22:33:44:66"}, {TrustedID: "c", Manufacturer: "Example", SerialNumber: "SERIAL-B", MAC: "00:11:22:33:44:77"}}
	for _, device := range devices {
		registry.Resolve("site", device)
	}
	got, err := registry.Resolve("site", Device{Manufacturer: "Example", SerialNumber: "SERIAL-B", MAC: "00:11:22:33:44:55"})
	if !errors.Is(err, ErrAmbiguous) || got.ID != "" {
		t.Fatalf("minted unsupported identity %+v %v", got, err)
	}
}

func TestTypedIdentifiersPersistAcrossIndependentSources(t *testing.T) {
	path := filepath.Join(t.TempDir(), "registry.json")
	r, _ := OpenRegistry(path, 10)
	ad := "00112233-4455-6677-8899-aabbccddeeff"
	machine := "11112233-4455-6677-8899-aabbccddeeff"
	first, err := r.Resolve("site", Device{MAC: "00:11:22:33:44:55"})
	if err != nil {
		t.Fatal(err)
	}
	enriched, err := r.Resolve("site", Device{MAC: "00:11:22:33:44:55", TrustedIDs: map[string]string{"ad_guid": ad, "machine_uuid": machine}})
	if err != nil || enriched.ID != first.ID {
		t.Fatalf("stronger aliases replaced assigned ID: %+v %v", enriched, err)
	}
	r, _ = OpenRegistry(path, 10)
	for kind, value := range map[string]string{"ad_guid": ad, "machine_uuid": machine} {
		got, err := r.Resolve("site", Device{TrustedIDs: map[string]string{kind: value}})
		if err != nil || got.ID != first.ID {
			t.Fatalf("%s did not retain identity: %+v %v", kind, got, err)
		}
	}
}

func TestConflictingTypedMachineIDsNeverMergeByMAC(t *testing.T) {
	r, _ := OpenRegistry(filepath.Join(t.TempDir(), "registry.json"), 10)
	a, err := r.Resolve("site", Device{MAC: "00:11:22:33:44:55", TrustedIDs: map[string]string{"machine_uuid": "00112233-4455-6677-8899-aabbccddeeff"}})
	if err != nil {
		t.Fatal(err)
	}
	b, err := r.Resolve("site", Device{MAC: "00:11:22:33:44:55", TrustedIDs: map[string]string{"machine_uuid": "11112233-4455-6677-8899-aabbccddeeff"}})
	if !errors.Is(err, ErrAmbiguous) || a.ID == b.ID {
		t.Fatalf("conflicting machines merged: %+v %v", b, err)
	}
}

func TestKnownAliasesStillResolveAtIdentifierCapacity(t *testing.T) {
	r, _ := OpenRegistry(filepath.Join(t.TempDir(), "registry.json"), 10)
	for i := 0; i < 63; i++ {
		_, err := r.Resolve("site", Device{TrustedID: "assigned", MAC: fmt.Sprintf("00:11:22:33:44:%02x", i)})
		if err != nil {
			t.Fatalf("unique identifier %d rejected: %v", i+2, err)
		}
	}
	if _, err := r.Resolve("site", Device{TrustedID: "assigned", MAC: "00:11:22:33:44:00"}); err != nil {
		t.Fatalf("known alias rejected at capacity: %v", err)
	}
}

func TestTrustedMachineIdentityCanHaveMultipleAddresses(t *testing.T) {
	r, _ := OpenRegistry(filepath.Join(t.TempDir(), "registry.json"), 10)
	ids := map[string]string{"machine_uuid": "00112233-4455-6677-8899-aabbccddeeff"}
	got, err := r.ResolveBatch("site", []Device{
		{IP: "192.0.2.1", MAC: "00:11:22:33:44:01", TrustedIDs: ids},
		{IP: "192.0.2.2", MAC: "00:11:22:33:44:02", TrustedIDs: ids},
	})
	if err != nil || len(got) != 2 || got[0].ID == "" || got[0].ID != got[1].ID {
		t.Fatalf("one machine split by its interfaces: %+v %v", got, err)
	}
}
