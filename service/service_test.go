package service

import (
	"context"
	"errors"
	"path/filepath"
	"sync"
	"testing"
	"time"

	hostmonitor "github.com/Ceburu-Systems-Inc/ceburu-host-monitor"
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
