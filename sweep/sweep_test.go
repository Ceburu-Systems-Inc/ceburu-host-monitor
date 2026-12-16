package sweep

import (
	"context"
	"errors"
	"net"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	hostmonitor "github.com/Ceburu-Systems-Inc/ceburu-host-monitor"
)

func TestExpand(t *testing.T) {
	got, err := Expand([]string{"10.0.0.0/30", "10.0.0.2", "192.168.1.7"}, 100)
	if err != nil || strings.Join(got, ",") != "10.0.0.1,10.0.0.2,192.168.1.7" {
		t.Fatalf("got %v %v", got, err)
	}
	if got, _ = Expand([]string{"10.1.1.4/31"}, 10); len(got) != 2 {
		t.Fatalf("/31 should keep both addresses: %v", got)
	}
	if _, err = Expand([]string{"10.0.0.0/16"}, 1000); err == nil {
		t.Fatal("a /16 must exceed 1000 hosts")
	}
	if _, err = Expand([]string{"fe80::1"}, 10); err == nil {
		t.Fatal("IPv6 must be rejected")
	}
	if _, err = Expand([]string{"nonsense"}, 10); err == nil {
		t.Fatal("garbage must be rejected")
	}
}

func TestClassify(t *testing.T) {
	cases := []struct {
		name string
		host Host
		os   string
		tr   string
		ok   bool
	}{
		{"winrm https", Host{Open: []int{135, 445, 5986}}, "windows", "winrm", true},
		{"rpc only", Host{Open: []int{135, 445}}, "windows", "wmi", true},
		{"linux", Host{Open: []int{22, 80}, Banners: map[int]string{22: "SSH-2.0-OpenSSH_9.6p1 Ubuntu"}}, "linux", "ssh", true},
		{"ssh on 2222", Host{Open: []int{2222}, Banners: map[int]string{2222: "SSH-2.0-OpenSSH_9.6p1"}}, "linux", "ssh", true},
		{"linux with samba", Host{Open: []int{22, 445}}, "linux", "ssh", true},
		{"windows openssh", Host{Open: []int{22, 445}, Banners: map[int]string{22: "SSH-2.0-OpenSSH_for_Windows_8.1"}}, "windows", "", false},
		{"cisco", Host{Open: []int{22}, Banners: map[int]string{22: "SSH-2.0-Cisco-1.25"}}, "network", "snmp", true},
		{"esxi", Host{Open: []int{443, 902}}, "esxi", "vsphere", false},
		{"winrm http only", Host{Open: []int{5985}}, "windows", "", false},
		{"rdp only", Host{Open: []int{3389}}, "windows", "", false},
		{"web only", Host{Open: []int{80}}, "", "", false},
		{"nothing", Host{}, "", "", false},
	}
	for _, c := range cases {
		g := Classify(c.host, hostmonitor.DefaultConfig().WinRM)
		if c.name == "ssh on 2222" && g.Port != 2222 {
			t.Errorf("ssh port: %+v", g)
		}
		if g.OS != c.os || g.Transport != c.tr || g.Supported != c.ok || g.Reason == "" {
			t.Errorf("%s: %+v", c.name, g)
		}
	}
}

func TestProbeSeesOpenRefusedAndSilent(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	go func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			conn.Write([]byte("SSH-2.0-OpenSSH_9.6p1 Ubuntu\r\n\x00\x01evil"))
			conn.Close()
		}
	}()
	open := listener.Addr().(*net.TCPAddr).Port
	// A closed local port answers with a reset, which still proves the host is alive.
	closed, _ := net.Listen("tcp", "127.0.0.1:0")
	refused := closed.Addr().(*net.TCPAddr).Port
	closed.Close()
	host := Probe(context.Background(), "127.0.0.1", []int{refused}, time.Second)
	if !host.Alive || len(host.Open) != 0 {
		t.Fatalf("refused port should mean alive, nothing open: %+v", host)
	}
	host = Probe(context.Background(), "127.0.0.1", []int{open, refused}, time.Second)
	if !host.Alive || len(host.Open) != 1 || host.Open[0] != open {
		t.Fatalf("%+v", host)
	}
	// Banner capture is only wired to well-known ports, so check the cleaner directly.
	if got := clean("SSH-2.0-x\r\n\x00\x01evil"); got != "SSH-2.0-xevil" {
		t.Fatalf("clean: %q", got)
	}
	if len(clean(strings.Repeat("a", 500))) != 200 {
		t.Fatal("banner must be capped")
	}
}

type memorySink struct {
	mu      sync.Mutex
	batches []hostmonitor.Batch
}

func (m *memorySink) Write(_ context.Context, b hostmonitor.Batch) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.batches = append(m.batches, b)
	return nil
}
func (m *memorySink) last(ip string) (hostmonitor.Batch, bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	for i := len(m.batches) - 1; i >= 0; i-- {
		if m.batches[i].Target.ID == ip {
			return m.batches[i], true
		}
	}
	return hostmonitor.Batch{}, false
}

type fleet struct {
	mu    sync.Mutex
	hosts map[string]Host
}

func (f *fleet) set(h Host) { f.mu.Lock(); f.hosts[h.IP] = h; f.mu.Unlock() }
func (f *fleet) probe(_ context.Context, ip string, _ []int, _ time.Duration) Host {
	f.mu.Lock()
	defer f.mu.Unlock()
	if h, ok := f.hosts[ip]; ok {
		return h
	}
	return Host{IP: ip}
}

func newEngine(t *testing.T, f *fleet, identify hostmonitor.Collector) (*Engine, *memorySink) {
	t.Helper()
	dir := t.TempDir()
	store, err := OpenStore(filepath.Join(dir, "state.json"), 1000)
	if err != nil {
		t.Fatal(err)
	}
	cfg := hostmonitor.DefaultConfig().Discovery
	cfg.Enabled, cfg.Ranges, cfg.DownAfter = true, []string{"10.0.0.0/29"}, 3
	cfg.TargetsFile = filepath.Join(dir, "targets.json")
	cfg.StatePath = filepath.Join(dir, "state.json")
	sink := &memorySink{}
	return &Engine{Config: cfg, WinRM: hostmonitor.DefaultConfig().WinRM, Credentials: hostmonitor.CredentialPools{Linux: []string{"A", "B"}, Windows: []string{"W"}}, CollectorID: "c1", Store: store, Sink: sink, Identify: identify, Probe: f.probe}, sink
}

func TestDownNeedsConsecutiveMissesAndRecovers(t *testing.T) {
	f := &fleet{hosts: map[string]Host{"10.0.0.2": {IP: "10.0.0.2", Alive: true, Open: []int{22}, RTT: time.Millisecond}}}
	e, sink := newEngine(t, f, nil)
	ctx := context.Background()
	s, err := e.Sweep(ctx)
	if err != nil || s.Alive != 1 || s.New != 1 {
		t.Fatalf("%+v %v", s, err)
	}
	if b, ok := sink.last("10.0.0.2"); !ok || b.Group != ReachabilityGroup || b.Records[0].Metrics["up"].Value != 1 || b.Records[0].Attributes["transition"] != "new" {
		t.Fatalf("%+v", b)
	}
	if _, ok := sink.last("10.0.0.3"); ok {
		t.Fatal("a never-seen address must not be reported")
	}
	f.set(Host{IP: "10.0.0.2"}) // stops answering
	for i := 1; i <= 2; i++ {
		e.Status(ctx)
		b, _ := sink.last("10.0.0.2")
		if b.Records[0].Metrics["up"].Value != 1 || b.Records[0].Metrics["probe_alive"].Value != 0 || int(b.Records[0].Metrics["consecutive_misses"].Value) != i {
			t.Fatalf("miss %d should not be down yet: %+v", i, b.Records[0].Metrics)
		}
	}
	s, _ = e.Status(ctx)
	b, _ := sink.last("10.0.0.2")
	if s.WentDown != 1 || b.Records[0].Metrics["up"].Value != 0 || b.Records[0].Attributes["status"] != "down" || b.Records[0].Attributes["transition"] != "down" {
		t.Fatalf("third miss must mark it down: %+v %+v", s, b.Records[0])
	}
	// One late answer is enough to be up again; the device was never forgotten.
	f.set(Host{IP: "10.0.0.2", Alive: true, Open: []int{22}})
	s, _ = e.Status(ctx)
	b, _ = sink.last("10.0.0.2")
	if s.CameUp != 1 || b.Records[0].Metrics["up"].Value != 1 || b.Records[0].Attributes["transition"] != "up" {
		t.Fatalf("%+v %+v", s, b.Records[0])
	}
}

func TestStatePersistsAcrossRestart(t *testing.T) {
	f := &fleet{hosts: map[string]Host{"10.0.0.2": {IP: "10.0.0.2", Alive: true, Open: []int{22}}}}
	e, _ := newEngine(t, f, nil)
	e.Sweep(context.Background())
	f.set(Host{IP: "10.0.0.2"})
	e.Status(context.Background())
	store, err := OpenStore(e.Config.StatePath, 1000)
	if err != nil {
		t.Fatal(err)
	}
	entry, ok := store.Get("10.0.0.2")
	if !ok || entry.Misses != 1 || !entry.Up {
		t.Fatalf("%+v", entry)
	}
	e2 := &Engine{Config: e.Config, Store: store, Probe: f.probe}
	e2.Status(context.Background())
	e2.Status(context.Background())
	if entry, _ = store.Get("10.0.0.2"); entry.Up {
		t.Fatal("misses carried over a restart should reach the threshold")
	}
}

func TestIdentifyBuildsTargetsWithWinnerFirst(t *testing.T) {
	f := &fleet{hosts: map[string]Host{
		"10.0.0.2": {IP: "10.0.0.2", Alive: true, Open: []int{22}},
		"10.0.0.3": {IP: "10.0.0.3", Alive: true, Open: []int{22}},
		"10.0.0.4": {IP: "10.0.0.4", Alive: true, Open: []int{80}}, // not monitorable
	}}
	var tried sync.Map
	identify := hostmonitor.CollectorFunc(func(_ context.Context, r hostmonitor.Request) (hostmonitor.Result, error) {
		tried.Store(r.Target.ID, r.Target.CredentialRefs)
		if r.Target.ID == "10.0.0.3" {
			return hostmonitor.Result{}, &hostmonitor.CollectionError{Code: "credential_check_failed", Cause: errors.New("denied")}
		}
		return hostmonitor.Result{Records: []hostmonitor.Record{{ID: "h", Attributes: map[string]any{"hostname": "web-01"}}}}, nil
	})
	e, _ := newEngine(t, f, identify)
	s, err := e.Sweep(context.Background())
	if err != nil || s.Authenticated != 1 || s.Unidentified != 1 {
		t.Fatalf("%+v %v", s, err)
	}
	if _, ok := tried.Load("10.0.0.4"); ok {
		t.Fatal("a device that is not monitorable must not be logged in to")
	}
	targets := e.Targets()
	if len(targets) != 1 || targets[0].ID != "10.0.0.2" || targets[0].Transport != "ssh" || targets[0].OS != "linux" || targets[0].Labels["hostname"] != "web-01" || len(targets[0].CredentialRefs) != 2 {
		t.Fatalf("%+v", targets)
	}
	entry, _ := e.Store.Get("10.0.0.3")
	if entry.Authenticated || entry.IdentifyCode != "credential_check_failed" {
		t.Fatalf("%+v", entry)
	}
	changed, err := e.WriteTargets()
	if err != nil || !changed {
		t.Fatal(changed, err)
	}
	if changed, _ = e.WriteTargets(); changed {
		t.Fatal("an unchanged list must not rewrite the file")
	}
	loaded, err := LoadTargets(e.Config.TargetsFile)
	if err != nil || len(loaded) != 1 || loaded[0].Address != "10.0.0.2" {
		t.Fatalf("%+v %v", loaded, err)
	}
	// Skip keeps hand-written targets from being monitored twice.
	e.Skip = map[string]bool{"10.0.0.2": true}
	if len(e.Targets()) != 0 {
		t.Fatal("skipped address must not become a target")
	}
}

func TestNoCredentialsMeansTrackOnly(t *testing.T) {
	f := &fleet{hosts: map[string]Host{"10.0.0.2": {IP: "10.0.0.2", Alive: true, Open: []int{22}}}}
	called := false
	e, _ := newEngine(t, f, hostmonitor.CollectorFunc(func(context.Context, hostmonitor.Request) (hostmonitor.Result, error) {
		called = true
		return hostmonitor.Result{}, nil
	}))
	e.Credentials = hostmonitor.CredentialPools{}
	e.Sweep(context.Background())
	if called || len(e.Targets()) != 0 {
		t.Fatal("without credentials nothing may log in")
	}
}

func TestDeviceIsTriedOnlyWithItsOwnKindOfLogin(t *testing.T) {
	f := &fleet{hosts: map[string]Host{
		"10.0.0.2": {IP: "10.0.0.2", Alive: true, Open: []int{22}},   // ssh
		"10.0.0.3": {IP: "10.0.0.3", Alive: true, Open: []int{5986}}, // winrm
	}}
	var tried sync.Map
	identify := hostmonitor.CollectorFunc(func(_ context.Context, r hostmonitor.Request) (hostmonitor.Result, error) {
		tried.Store(r.Target.ID, r.Target.CredentialRefs)
		return hostmonitor.Result{Records: []hostmonitor.Record{{ID: "h", Attributes: map[string]any{"hostname": "h"}}}}, nil
	})
	e, _ := newEngine(t, f, identify)
	if _, err := e.Sweep(context.Background()); err != nil {
		t.Fatal(err)
	}
	for id, want := range map[string][]string{"10.0.0.2": {"A", "B"}, "10.0.0.3": {"W"}} {
		got, _ := tried.Load(id)
		if !slices.Equal(got.([]string), want) {
			t.Errorf("%s tried %v, want only %v", id, got, want)
		}
	}
}

func TestClassifyWinRMHTTP(t *testing.T) {
	http := hostmonitor.WinRMConfig{UseSSL: false}
	if g := Classify(Host{Open: []int{135, 5985}}, http); g.Transport != "winrm" || g.Port != 5985 || !g.Supported {
		t.Errorf("use_ssl false must pick winrm on 5985: %+v", g)
	}
	if g := Classify(Host{Open: []int{5986}}, http); g.Supported || !strings.Contains(g.Reason, "use_ssl") {
		t.Errorf("an HTTPS-only host with use_ssl false must say why it is not used: %+v", g)
	}
	if g := Classify(Host{Open: []int{5985}}, hostmonitor.DefaultConfig().WinRM); g.Supported || !strings.Contains(g.Reason, "use_ssl") {
		t.Errorf("an HTTP-only host with use_ssl true must say how to enable it: %+v", g)
	}
}

func TestLoginFailureNamesTheMissingLocalSetup(t *testing.T) {
	f := &fleet{hosts: map[string]Host{"10.0.0.2": {IP: "10.0.0.2", Alive: true, Open: []int{22}}}}
	e, _ := newEngine(t, f, hostmonitor.CollectorFunc(func(context.Context, hostmonitor.Request) (hostmonitor.Result, error) {
		return hostmonitor.Result{}, errors.New("credentials unavailable or invalid") // what transport returns for a missing variable or known_hosts file
	}))
	if _, err := e.Sweep(context.Background()); err != nil {
		t.Fatal(err)
	}
	entry, _ := e.Store.Get("10.0.0.2")
	if entry.IdentifyCode != "credentials_unavailable" {
		t.Fatalf("code %q, want credentials_unavailable", entry.IdentifyCode)
	}
}

func TestSNMPDeviceIsRegisteredWithWorkingVersion(t *testing.T) {
	f := &fleet{hosts: map[string]Host{"10.0.0.2": {IP: "10.0.0.2", Alive: true, Open: []int{22}, Banners: map[int]string{22: "SSH-2.0-Cisco-1.25"}}}}
	identify := hostmonitor.CollectorFunc(func(_ context.Context, r hostmonitor.Request) (hostmonitor.Result, error) {
		if r.Target.Options.SNMPVersion != "2c" {
			return hostmonitor.Result{}, &hostmonitor.CollectionError{Code: "credential_check_failed", Cause: errors.New("denied")}
		}
		return hostmonitor.Result{Records: []hostmonitor.Record{{ID: "host", Attributes: map[string]any{"name": "sw-01"}}}}, nil
	})
	e, _ := newEngine(t, f, identify)
	e.Credentials.SNMP = []string{"S"}
	if s, err := e.Sweep(context.Background()); err != nil || s.Authenticated != 1 {
		t.Fatalf("%+v %v", s, err)
	}
	targets := e.Targets()
	if len(targets) != 1 || targets[0].Transport != "snmp" || targets[0].OS != "network" || targets[0].Options.SNMPVersion != "2c" || len(targets[0].CredentialRefs) != 1 {
		t.Fatalf("%+v", targets)
	}
}

// A Linux guess resting on a bare OpenSSH banner is asked over SNMP first; one whose banner names a
// distribution is not, and a bare one nothing answers on stays an unidentified SSH guess.
func TestBareOpenSSHIsAskedOverSNMPFirst(t *testing.T) {
	bare, distro := map[int]string{22: "SSH-2.0-OpenSSH_8.9"}, map[int]string{22: "SSH-2.0-OpenSSH_8.9p1 Ubuntu-3ubuntu0.6"}
	f := &fleet{hosts: map[string]Host{
		"10.0.0.2": {IP: "10.0.0.2", Alive: true, Open: []int{22}, Banners: bare},   // an appliance
		"10.0.0.3": {IP: "10.0.0.3", Alive: true, Open: []int{22}, Banners: bare},   // answers neither
		"10.0.0.4": {IP: "10.0.0.4", Alive: true, Open: []int{22}, Banners: distro}, // Linux, wrong password
	}}
	var snmpTried sync.Map
	identify := hostmonitor.CollectorFunc(func(_ context.Context, r hostmonitor.Request) (hostmonitor.Result, error) {
		if r.Target.Transport == "snmp" {
			snmpTried.Store(r.Target.ID, true)
			if r.Target.ID == "10.0.0.2" && r.Target.Options.SNMPVersion == "2c" {
				return hostmonitor.Result{Records: []hostmonitor.Record{{ID: "host", Attributes: map[string]any{"name": "nas-01"}}}}, nil
			}
		}
		return hostmonitor.Result{}, &hostmonitor.CollectionError{Code: "credential_check_failed", Cause: errors.New("denied")}
	})
	e, _ := newEngine(t, f, identify)
	e.Credentials.SNMP = []string{"S"}
	if s, err := e.Sweep(context.Background()); err != nil || s.Authenticated != 1 || s.Unidentified != 2 {
		t.Fatalf("%+v %v", s, err)
	}
	targets := e.Targets()
	if len(targets) != 1 || targets[0].ID != "10.0.0.2" || targets[0].Transport != "snmp" || targets[0].OS != "network" || targets[0].Options.SNMPVersion != "2c" {
		t.Fatalf("%+v", targets)
	}
	if _, ok := snmpTried.Load("10.0.0.4"); ok {
		t.Fatal("a device whose banner names a distribution must not be asked over SNMP")
	}
	if entry, _ := e.Store.Get("10.0.0.3"); entry.Authenticated || entry.Guess.Transport != "ssh" || entry.IdentifyCode != "credential_check_failed" {
		t.Fatalf("a device nothing accepted must stay an unidentified ssh guess: %+v", entry)
	}
}

func TestBareOpenSSHBanner(t *testing.T) {
	for banner, want := range map[string]bool{
		"":                                       false, // no banner read: no evidence either way
		"ssh-2.0-openssh_8.9":                    true,
		"ssh-2.0-openssh_9.6p1 ubuntu-3ubuntu13": false,
		"ssh-2.0-openssh_9.2p1 debian-2":         false,
		"ssh-2.0-dropbear_2022.83":               false,
	} {
		if got := bareOpenSSH(banner); got != want {
			t.Errorf("%q: %v", banner, got)
		}
	}
	if g := Classify(Host{Open: []int{22}, Banners: map[int]string{22: "SSH-2.0-OpenSSH_8.9"}}, hostmonitor.DefaultConfig().WinRM); !g.MaybeNetwork || g.Transport != "ssh" {
		t.Fatalf("%+v", g)
	}
}

// An excluded device is found and tracked, but never logged in to over SSH, WinRM or WMI; an SNMP read is
// still allowed, as in the C++ agent's discovery.
func TestExcludedDeviceGetsNoSSHLoginButMayAnswerSNMP(t *testing.T) {
	bare := map[int]string{22: "SSH-2.0-OpenSSH_8.9"}
	f := &fleet{hosts: map[string]Host{
		"10.0.0.2": {IP: "10.0.0.2", Alive: true, Open: []int{22}, Banners: map[int]string{22: "SSH-2.0-OpenSSH_9.6p1 Ubuntu-3"}}, // Linux, excluded
		"10.0.0.3": {IP: "10.0.0.3", Alive: true, Open: []int{22}, Banners: bare},                                                 // appliance, excluded
		"10.0.0.4": {IP: "10.0.0.4", Alive: true, Open: []int{22}, Banners: bare},                                                 // appliance, not excluded: answers SNMP first, so SSH is never needed
	}}
	var tried sync.Map // address|transport
	identify := hostmonitor.CollectorFunc(func(_ context.Context, r hostmonitor.Request) (hostmonitor.Result, error) {
		tried.Store(r.Target.ID+"|"+r.Target.Transport, true)
		if r.Target.Transport == "snmp" && r.Target.Options.SNMPVersion == "2c" {
			return hostmonitor.Result{Records: []hostmonitor.Record{{ID: "h", Attributes: map[string]any{"name": "sw"}}}}, nil
		}
		return hostmonitor.Result{}, &hostmonitor.CollectionError{Code: "credential_check_failed", Cause: errors.New("denied")}
	})
	e, _ := newEngine(t, f, identify)
	e.Credentials.SNMP = []string{"S"}
	e.Exclude = []string{"10.0.0.2", "10.0.0.3"}
	if _, err := e.Sweep(context.Background()); err != nil {
		t.Fatal(err)
	}
	for key, want := range map[string]bool{"10.0.0.2|ssh": false, "10.0.0.2|snmp": false, "10.0.0.3|ssh": false, "10.0.0.3|snmp": true, "10.0.0.4|ssh": false, "10.0.0.4|snmp": true} {
		if _, got := tried.Load(key); got != want {
			t.Errorf("%s tried: %v, want %v", key, got, want)
		}
	}
	for _, ip := range []string{"10.0.0.2", "10.0.0.3", "10.0.0.4"} {
		if entry, ok := e.Store.Get(ip); !ok || !entry.Up {
			t.Errorf("%s must still be tracked: %+v", ip, entry)
		}
	}
}

func TestRequestRunsASweepAndCancelStopsIt(t *testing.T) {
	f := &fleet{hosts: map[string]Host{}}
	e, _ := newEngine(t, f, nil)
	var probes atomic.Int32
	release := make(chan struct{})
	e.Probe = func(ctx context.Context, ip string, _ []int, _ time.Duration) Host {
		probes.Add(1)
		select {
		case <-release:
		case <-ctx.Done():
		}
		return Host{IP: ip}
	}
	e.Config.Interval, e.Config.StatusInterval = hostmonitor.Duration(time.Hour), hostmonitor.Duration(time.Hour)
	ctx, stop := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { e.Run(ctx, nil); close(done) }()
	defer func() { stop(); <-done }()

	waitFor := func(what string, ok func() bool) {
		t.Helper()
		for i := 0; i < 500 && !ok(); i++ {
			time.Sleep(10 * time.Millisecond)
		}
		if !ok() {
			t.Fatal("timed out: " + what)
		}
	}
	waitFor("first sweep running", e.Running)
	if err := e.Request(); !errors.Is(err, ErrBusy) {
		t.Fatalf("request during a pass = %v, want ErrBusy", err)
	}
	if !e.Cancel(5 * time.Second) {
		t.Fatal("cancel did not stop the pass")
	}
	waitFor("idle", func() bool { return !e.Running() })
	before := probes.Load()
	if err := e.Request(); err != nil {
		t.Fatal(err)
	}
	waitFor("requested sweep", func() bool { return probes.Load() > before })
	close(release)
}
