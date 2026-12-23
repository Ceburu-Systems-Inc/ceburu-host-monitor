package service

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"net"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	hostmonitor "github.com/Ceburu-Systems-Inc/ceburu-host-monitor"
	"github.com/Ceburu-Systems-Inc/ceburu-host-monitor/credtest"
)

type nullSink struct{}

func (nullSink) Write(context.Context, hostmonitor.Batch) error { return nil }

func target(id string) hostmonitor.Target {
	return hostmonitor.Target{ID: id, Address: "127.0.0.1", OS: "linux", Transport: "local"}
}

func TestReloadSwapsTheConfigAndStatusFollows(t *testing.T) {
	collectors := map[hostmonitor.Group]hostmonitor.Collector{}
	for _, g := range hostmonitor.Groups {
		collectors[g] = hostmonitor.CollectorFunc(func(context.Context, hostmonitor.Request) (hostmonitor.Result, error) {
			return hostmonitor.Result{}, nil
		})
	}
	cfg := hostmonitor.DefaultConfig()
	cfg.CollectorID = "c1"
	cfg.Targets = []hostmonitor.Target{target("one")}
	cfg.StatePath = filepath.Join(t.TempDir(), "state.json")
	s := New(collectors, nullSink{}, nil)
	ctx, stop := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- s.Run(ctx, cfg) }()

	targets := func() int {
		seen := map[string]bool{}
		for _, task := range s.Status().Tasks {
			seen[task.TargetID] = true
		}
		return len(seen)
	}
	waitFor := func(want int) {
		t.Helper()
		for i := 0; i < 500 && targets() != want; i++ {
			time.Sleep(10 * time.Millisecond)
		}
		if got := targets(); got != want {
			t.Fatalf("targets = %d, want %d", got, want)
		}
	}
	select {
	case err := <-done:
		t.Fatal(err)
	case <-time.After(200 * time.Millisecond):
	}
	waitFor(1)
	if err := s.RunDiscovery(); err == nil {
		t.Fatal("discovery is off in this config, RunDiscovery must say so")
	}
	if !s.CancelDiscovery(time.Second) {
		t.Fatal("nothing runs, so cancel must report idle")
	}
	bad := cfg
	bad.Targets = []hostmonitor.Target{{ID: "x"}}
	if err := s.Reload(bad); err == nil {
		t.Fatal("an invalid config must be refused")
	}
	cfg.Targets = append(cfg.Targets, target("two"))
	if err := s.Reload(cfg); err != nil {
		t.Fatal(err)
	}
	waitFor(2)
	stop()
	if err := <-done; err != nil && !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
}

func TestProvisionalLocalVCenterIsReplacedInTheRunningConfig(t *testing.T) {
	var mu sync.Mutex
	local := hostmonitor.LocalAppliance{Endpoint: "10.0.0.8", Names: []string{"10.0.0.8", "localhost"}, Provisional: true}
	saved, retry := hostmonitor.DetectLocalVCenter, localVCenterRetry
	hostmonitor.DetectLocalVCenter = func() (hostmonitor.LocalAppliance, bool) {
		mu.Lock()
		defer mu.Unlock()
		return local, true
	}
	localVCenterRetry = 10 * time.Millisecond
	t.Cleanup(func() { hostmonitor.DetectLocalVCenter, localVCenterRetry = saved, retry })
	collectors := map[hostmonitor.Group]hostmonitor.Collector{}
	for _, g := range hostmonitor.Groups {
		collectors[g] = hostmonitor.CollectorFunc(func(context.Context, hostmonitor.Request) (hostmonitor.Result, error) {
			return hostmonitor.Result{}, nil
		})
	}
	cfg := hostmonitor.DefaultConfig() // no targets: the appliance monitors itself
	cfg.CollectorID = "c1"
	cfg.StatePath = filepath.Join(t.TempDir(), "state.json")
	s := New(collectors, nullSink{}, nil)
	ctx, stop := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- s.Run(ctx, cfg) }()
	waitForVCenter := func(want string) {
		t.Helper()
		var ids []string
		for i := 0; i < 500; i++ {
			ids = ids[:0]
			for _, task := range s.Status().Tasks {
				if task.Group == hostmonitor.Hypervisor && task.TargetID != "local" {
					ids = append(ids, task.TargetID)
				}
			}
			if len(ids) == 1 && ids[0] == want {
				return
			}
			time.Sleep(10 * time.Millisecond)
		}
		t.Fatalf("vCenter targets %v, want only %s", ids, want)
	}
	waitForVCenter("10.0.0.8")
	mu.Lock()
	local = hostmonitor.LocalAppliance{Endpoint: "vcsa.lab", Names: []string{"10.0.0.8", "localhost", "vcsa.lab"}}
	mu.Unlock()
	waitForVCenter("vcsa.lab") // the certificate was read: the running config follows, no restart
	stop()
	if err := <-done; err != nil && !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
}

func idleCollectors() map[hostmonitor.Group]hostmonitor.Collector {
	collectors := map[hostmonitor.Group]hostmonitor.Collector{}
	for _, g := range hostmonitor.Groups {
		collectors[g] = hostmonitor.CollectorFunc(func(context.Context, hostmonitor.Request) (hostmonitor.Result, error) {
			return hostmonitor.Result{}, nil
		})
	}
	return collectors
}

// startService runs s until the test ends or the returned stop is called.
func startService(t *testing.T, s *Service, cfg hostmonitor.Config) (stop func()) {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- s.Run(ctx, cfg) }()
	var once sync.Once
	stop = func() {
		once.Do(func() {
			cancel()
			if err := <-done; err != nil && !errors.Is(err, context.Canceled) {
				t.Error(err)
			}
		})
	}
	t.Cleanup(stop)
	return stop
}

// testWhenRunning retries while Run is still starting.
func testWhenRunning(t *testing.T, s *Service, jobs []credtest.Job) []credtest.JobResult {
	t.Helper()
	for i := 0; ; i++ {
		results, err := s.TestCredentials(context.Background(), jobs)
		if !errors.Is(err, ErrNotRunning) || i == 500 {
			if err != nil {
				t.Fatal(err)
			}
			return results
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func TestCredentialTestsRunWithDiscoveryOnAndOff(t *testing.T) {
	for name, discovery := range map[string]bool{"discovery-off": false, "discovery-on": true} {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			cfg := hostmonitor.DefaultConfig()
			cfg.CollectorID = "c1"
			cfg.Targets = []hostmonitor.Target{target("one")}
			cfg.StatePath = filepath.Join(dir, "state.json")
			if discovery {
				// Only a closed loopback port is probed: it answers with a refusal, and nothing logs in.
				closed, _ := net.Listen("tcp", "127.0.0.1:0")
				port := closed.Addr().(*net.TCPAddr).Port
				closed.Close()
				cfg.Discovery.Enabled, cfg.Discovery.Ranges, cfg.Discovery.Ports = true, []string{"127.0.0.1"}, []int{port}
				cfg.Discovery.TargetsFile, cfg.Discovery.StatePath = filepath.Join(dir, "targets.json"), filepath.Join(dir, "discovery.json")
			}
			s := New(idleCollectors(), nullSink{}, nil)
			jobs := []credtest.Job{{ID: "j1", Kind: "vmware_api", Target: "127.0.0.1"}}
			if _, err := s.TestCredentials(context.Background(), jobs); !errors.Is(err, ErrNotRunning) {
				t.Fatalf("before Run: %v", err)
			}
			stop := startService(t, s, cfg)
			results := testWhenRunning(t, s, jobs)
			if len(results) != 1 || results[0].ID != "j1" || results[0].Status != "not_supported" {
				t.Fatalf("%+v", results)
			}
			if s.Status().DiscoveryEnabled != discovery {
				t.Fatalf("discovery enabled = %v", s.Status().DiscoveryEnabled)
			}
			stop()
			if _, err := s.TestCredentials(context.Background(), jobs); !errors.Is(err, ErrNotRunning) {
				t.Fatalf("after Run: %v", err)
			}
		})
	}
}

func TestCredentialTestsDoNotOverlapAndEndOnCancelOrShutdown(t *testing.T) {
	// A listener that accepts and never answers holds an SSH test until it is cancelled.
	silent, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	var held []net.Conn
	var mu sync.Mutex
	go func() {
		for {
			conn, e := silent.Accept()
			if e != nil {
				return
			}
			mu.Lock()
			held = append(held, conn)
			mu.Unlock()
		}
	}()
	t.Cleanup(func() {
		silent.Close()
		mu.Lock()
		for _, c := range held {
			c.Close()
		}
		mu.Unlock()
	})
	hang := []credtest.Job{{ID: "h", Kind: "ssh", Target: "127.0.0.1", Port: silent.Addr().(*net.TCPAddr).Port, TimeoutMS: 120000,
		Config: map[string]string{"username": "fixture", "password": "fixture-secret"}}}

	var logs bytes.Buffer
	cfg := hostmonitor.DefaultConfig()
	cfg.CollectorID = "c1"
	cfg.Targets = []hostmonitor.Target{target("one")}
	cfg.StatePath = filepath.Join(t.TempDir(), "state.json")
	s := New(idleCollectors(), nullSink{}, slog.New(slog.NewJSONHandler(&logs, nil)))
	stop := startService(t, s, cfg)
	testWhenRunning(t, s, nil)

	type outcome struct {
		results []credtest.JobResult
		err     error
	}
	run := func() chan outcome {
		ch := make(chan outcome, 1)
		go func() {
			r, e := s.TestCredentials(context.Background(), hang)
			ch <- outcome{r, e}
		}()
		for i := 0; i < 500 && !s.Status().CredentialTestRunning; i++ {
			time.Sleep(10 * time.Millisecond)
		}
		if !s.Status().CredentialTestRunning {
			t.Fatal("the credential test did not start")
		}
		return ch
	}
	canceled := func(ch chan outcome) {
		t.Helper()
		select {
		case o := <-ch:
			if o.err != nil || len(o.results) != 1 || o.results[0].Stage != "local" || o.results[0].Reason != "credtest failed: The check was canceled." {
				t.Fatalf("%v %+v", o.err, o.results)
			}
		case <-time.After(10 * time.Second):
			t.Fatal("the credential test did not end")
		}
	}

	first := run()
	if _, err := s.TestCredentials(context.Background(), hang); !errors.Is(err, ErrCredentialTestBusy) {
		t.Fatalf("overlapping test: %v", err)
	}
	if !s.CancelCredentialTest(10 * time.Second) {
		t.Fatal("cancel did not end the test")
	}
	canceled(first)

	second := run()
	stop() // the agent stopping ends the test it runs
	canceled(second)

	if strings.Contains(logs.String(), "fixture-secret") || !strings.Contains(logs.String(), `"msg":"credential_test"`) {
		t.Fatalf("log: %s", logs.String())
	}
}
