package sweep

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	hostmonitor "github.com/Ceburu-Systems-Inc/ceburu-host-monitor"
)

func TestParseImport(t *testing.T) {
	list, err := ParseImport(strings.NewReader("\xef\xbb\xbfmachine_id,ip,os_name,mac\n# a comment\n\nABC-1,10.0.0.5,\"Windows Server 2019\",AA-BB-CC-DD-EE-FF\n,10.0.0.6,Linux,\n,10.0.0.5,Linux,\n,10.0.0.0/24,x,\n,example.com,x,\n,10.0.0.7,Ubuntu,aabb.ccdd.eeff\n,10.0.0.8,x,not-a-mac\nX,10.0.0.9,x,\nX,10.0.0.10,x,\n"), 100)
	if err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(list.Order, ","); got != "10.0.0.5,10.0.0.6,10.0.0.7,10.0.0.8,10.0.0.9,10.0.0.10" {
		t.Fatalf("hosts %s", got)
	}
	h := list.Hints["10.0.0.5"]
	if h.MAC != "aabbccddeeff" || h.OSName != "Windows Server 2019" || h.MachineID != "ABC-1" {
		t.Fatalf("%+v", h)
	}
	if list.Hints["10.0.0.7"].MAC != "" {
		t.Fatal("a MAC already given to 10.0.0.5 must not be claimed twice")
	}
	if list.Hints["10.0.0.8"].MAC != "" || list.Hints["10.0.0.10"].MachineID != "" {
		t.Fatal("bad MAC and repeated machine id must be dropped")
	}
	if list.Rejected != 2 || list.Duplicates != 3 {
		t.Fatalf("rejected %d duplicates %d", list.Rejected, list.Duplicates)
	}
	// Headerless files are positional: ip,mac,os_name,machine_id.
	list, err = ParseImport(strings.NewReader("10.1.1.1,,Debian,\n"), 10)
	if err != nil || list.Hints["10.1.1.1"].OSName != "Debian" {
		t.Fatalf("%+v %v", list, err)
	}
	if _, err = ParseImport(strings.NewReader("ip\n10.0.0.0/8\n"), 10); err == nil {
		t.Fatal("a file with no usable row must be an error")
	}
	if _, err = ParseImport(strings.NewReader("1.1.1.1\n1.1.1.2\n1.1.1.3\n"), 2); err == nil {
		t.Fatal("more rows than max_hosts must be an error")
	}
}

func writeList(t *testing.T, path, text string) {
	t.Helper()
	if err := os.WriteFile(path, []byte(text), 0o600); err != nil {
		t.Fatal(err)
	}
}

func TestImportedHostsAreReportedAndFilled(t *testing.T) {
	f := &fleet{hosts: map[string]Host{"10.0.0.2": {IP: "10.0.0.2", Alive: true, Open: []int{22}, Banners: map[int]string{22: "SSH-2.0-OpenSSH_9.6"}}}}
	e, sink := newEngine(t, f, nil)
	e.Config.Ranges = nil
	e.Config.ImportFile = filepath.Join(t.TempDir(), "imported-devices.csv")
	writeList(t, e.Config.ImportFile, "ip,mac,os_name,machine_id\n10.0.0.2,,Windows Server 2019,\n10.0.0.9,,Ubuntu 22.04,\n")
	ctx := context.Background()
	if s, err := e.Sweep(ctx); err != nil || s.Probed != 2 {
		t.Fatalf("%+v %v", s, err)
	}
	// Never answered, but named by the file: reported as unreachable with a reason and the file's OS.
	b, ok := sink.last("10.0.0.9")
	if !ok {
		t.Fatal("a listed host that never answers must still be reported")
	}
	a := b.Records[0].Attributes
	if a["status"] != "unreachable" || a["unreachable_reason"] == "" || a["os_guess"] != "linux" || a["os_source"] != "import" || b.Records[0].Metrics["up"].Value != 0 {
		t.Fatalf("%+v", a)
	}
	// Discovery wins: it saw SSH, the file said Windows. Both are kept and the disagreement is flagged.
	b, _ = sink.last("10.0.0.2")
	a = b.Records[0].Attributes
	if a["os_guess"] != "linux" || a["os_source"] != "discovery" || a["import_os_name"] != "Windows Server 2019" || a["import_comment"] == nil {
		t.Fatalf("%+v", a)
	}
	// An unlisted, silent address is still not reported.
	if _, ok = sink.last("10.0.0.3"); ok {
		t.Fatal("unlisted silent host reported")
	}
	// Unreachable listed hosts are never monitoring targets.
	if len(e.Targets()) != 0 {
		t.Fatal("target built without a login")
	}
	// When it finally answers it comes up.
	f.set(Host{IP: "10.0.0.9", Alive: true, Open: []int{22}, Banners: map[int]string{22: "SSH-2.0-OpenSSH_9.6"}})
	e.Status(ctx)
	if b, _ = sink.last("10.0.0.9"); b.Records[0].Attributes["transition"] != "up" || b.Records[0].Metrics["up"].Value != 1 {
		t.Fatalf("%+v", b.Records[0])
	}
}

func TestBrokenOrMissingImportFileNeverForgetsHosts(t *testing.T) {
	f := &fleet{hosts: map[string]Host{}}
	e, _ := newEngine(t, f, nil)
	e.Config.Ranges = nil
	e.Config.ImportFile = filepath.Join(t.TempDir(), "list.csv")
	ctx := context.Background()
	writeList(t, e.Config.ImportFile, "10.0.0.5\n10.0.0.6\n")
	e.Sweep(ctx)
	if len(e.Store.All()) != 2 {
		t.Fatalf("%d entries", len(e.Store.All()))
	}
	writeList(t, e.Config.ImportFile, "garbage that has no address\n")
	e.Sweep(ctx)
	if len(e.Store.All()) != 2 {
		t.Fatal("an unusable file must keep the previous list")
	}
	writeList(t, e.Config.ImportFile, "10.0.0.5\n")
	e.Sweep(ctx)
	if all := e.Store.All(); len(all) != 1 || all[0].IP != "10.0.0.5" {
		t.Fatalf("a host dropped from the file that never answered should go: %+v", all)
	}
	// A host that did answer stays, no longer listed, once the file stops naming it.
	f.set(Host{IP: "10.0.0.5", Alive: true, Open: []int{22}})
	e.Sweep(ctx)
	writeList(t, e.Config.ImportFile, "10.0.0.77\n")
	e.Sweep(ctx)
	entry, ok := e.Store.Get("10.0.0.5")
	if !ok || entry.Listed || entry.LastSeen.IsZero() {
		t.Fatalf("%+v %v", entry, ok)
	}
	if err := os.Remove(e.Config.ImportFile); err != nil {
		t.Fatal(err)
	}
	if _, err := e.Sweep(ctx); err != nil {
		t.Fatalf("an absent file means no import: %v", err)
	}
}

func TestMachineIDMismatchIsFlagged(t *testing.T) {
	f := &fleet{hosts: map[string]Host{"10.0.0.2": {IP: "10.0.0.2", Alive: true, Open: []int{22}, Banners: map[int]string{22: "SSH-2.0-OpenSSH_9"}}}}
	identify := hostmonitor.CollectorFunc(func(context.Context, hostmonitor.Request) (hostmonitor.Result, error) {
		return hostmonitor.Result{Records: []hostmonitor.Record{{ID: "h", Attributes: map[string]any{"hostname": "web", "host_id": "ABCD-1234"}}}}, nil
	})
	e, _ := newEngine(t, f, identify)
	e.Config.ImportFile = filepath.Join(t.TempDir(), "l.csv")
	writeList(t, e.Config.ImportFile, "ip,os_name,machine_id\n10.0.0.2,Linux,{abcd1234}\n")
	e.Sweep(context.Background())
	if entry, _ := e.Store.Get("10.0.0.2"); entry.Comment != "" {
		t.Fatalf("braces and case must not matter: %q", entry.Comment)
	}
	writeList(t, e.Config.ImportFile, "ip,os_name,machine_id\n10.0.0.2,Linux,something-else\n")
	e.Sweep(context.Background())
	if entry, _ := e.Store.Get("10.0.0.2"); !strings.Contains(entry.Comment, "machine_id") {
		t.Fatalf("%q", entry.Comment)
	}
	_ = time.Second
}

func TestRangesAndImportTogetherAreDeduplicated(t *testing.T) {
	probes := map[string]int{}
	var mu sync.Mutex
	f := &fleet{hosts: map[string]Host{"10.0.0.2": {IP: "10.0.0.2", Alive: true, Open: []int{22}}}}
	e, _ := newEngine(t, f, nil)
	e.Probe = func(ctx context.Context, ip string, ports []int, d time.Duration) Host {
		mu.Lock()
		probes[ip]++
		mu.Unlock()
		return f.probe(ctx, ip, ports, d)
	}
	e.Config.Ranges = []string{"10.0.0.0/29"} // .1 to .6
	e.Config.ImportFile = filepath.Join(t.TempDir(), "l.csv")
	writeList(t, e.Config.ImportFile, "10.0.0.2\n10.0.0.5\n172.16.0.9\n")
	if s, err := e.Sweep(context.Background()); err != nil || s.Probed != 7 {
		t.Fatalf("6 from the range + 1 only the file names: %+v %v", s, err)
	}
	for ip, n := range probes {
		if n != 1 {
			t.Errorf("%s probed %d times", ip, n)
		}
	}
	if probes["172.16.0.9"] != 1 || probes["10.0.0.6"] != 1 {
		t.Fatalf("%v", probes)
	}
	// Import only: nothing outside the list is touched.
	probes = map[string]int{}
	e2, _ := newEngine(t, f, nil)
	e2.Probe = e.Probe
	e2.Config.Ranges, e2.Config.ImportFile = nil, e.Config.ImportFile
	e2.Sweep(context.Background())
	if len(probes) != 3 {
		t.Fatalf("import alone must probe only the listed hosts: %v", probes)
	}
}
