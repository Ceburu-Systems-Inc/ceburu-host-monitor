package hostmonitor

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Ceburu-Systems-Inc/ceburu-host-monitor/asset"
)

type captureSink struct {
	mu      sync.Mutex
	batches []Batch
	fail    bool
}

func (s *captureSink) Write(_ context.Context, b Batch) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.fail {
		return errors.New("offline")
	}
	s.batches = append(s.batches, b)
	return nil
}
func (s *captureSink) last() Batch {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.batches[len(s.batches)-1]
}
func newTestRunner(t *testing.T, c Config, collect Collector, s Sink) *Runner {
	t.Helper()
	r, e := New(c, map[Group]Collector{Services: collect}, s, WithLogger(slog.New(slog.NewTextHandler(io.Discard, nil))))
	if e != nil {
		t.Fatal(e)
	}
	return r
}

func TestStateChangesPartialAndFailedDelivery(t *testing.T) {
	c := testConfig()
	s := &captureSink{}
	result := Result{Records: []Record{{ID: "service", Attributes: map[string]any{"status": "running"}}}}
	r := newTestRunner(t, c, CollectorFunc(func(context.Context, Request) (Result, error) { return result, nil }), s)
	for i := 0; i < 2; i++ {
		if e := r.RunOnce(context.Background()); e != nil {
			t.Fatal(e)
		}
	}
	if len(s.last().Changes) != 0 || len(s.last().Records) != 0 {
		t.Fatal("unchanged inventory repeated")
	}
	result.Records[0].Attributes["status"] = "stopped"
	s.fail = true
	if e := r.RunOnce(context.Background()); e == nil {
		t.Fatal("delivery failure hidden")
	}
	s.fail = false
	if e := r.RunOnce(context.Background()); e != nil {
		t.Fatal(e)
	}
	if len(s.last().Changes) != 1 || s.last().Changes[0].Operation != "changed" {
		t.Fatalf("change lost: %+v", s.last())
	}
	result = Result{Partial: true}
	r.RunOnce(context.Background())
	if len(s.last().Changes) != 0 {
		t.Fatal("partial result deleted service")
	}
	result = Result{}
	r.RunOnce(context.Background())
	if len(s.last().Changes) != 1 || s.last().Changes[0].Operation != "removed" {
		t.Fatal("removal lost")
	}
}

func TestCursorPersistsOnlyAfterAcceptanceAndSurvivesRestart(t *testing.T) {
	c := testConfig()
	c.StatePath = filepath.Join(t.TempDir(), "state.json")
	s := &captureSink{}
	var cursor string
	collect := CollectorFunc(func(_ context.Context, req Request) (Result, error) {
		cursor = string(req.Cursor)
		return Result{Events: true, Records: []Record{{ID: "event-1"}}, Cursor: []byte(`"next"`)}, nil
	})
	r := newTestRunner(t, c, collect, s)
	s.fail = true
	r.RunOnce(context.Background())
	s.fail = false
	r.RunOnce(context.Background())
	if cursor != "" {
		t.Fatal("failed delivery advanced cursor")
	}
	r = newTestRunner(t, c, collect, s)
	if e := r.RunOnce(context.Background()); e != nil {
		t.Fatal(e)
	}
	if cursor != `"next"` {
		t.Fatalf("cursor not restored %q", cursor)
	}
	if len(s.last().Records) != 0 {
		t.Fatal("event replayed after persisted state")
	}
}

func TestThousandTargetsUseFixedWorkers(t *testing.T) {
	c := testConfig()
	c.Targets = nil
	c.Limits.Workers = 7
	c.Limits.ProtocolWorkers = map[string]int{"local": 3}
	for i := 0; i < 1000; i++ {
		c.Targets = append(c.Targets, Target{ID: fmt.Sprint(i), OS: "linux", Transport: "local", Groups: []Group{Services}})
	}
	var active, peak, count atomic.Int32
	collect := CollectorFunc(func(ctx context.Context, _ Request) (Result, error) {
		n := active.Add(1)
		defer active.Add(-1)
		for old := peak.Load(); n > old && !peak.CompareAndSwap(old, n); old = peak.Load() {
		}
		select {
		case <-time.After(time.Millisecond):
		case <-ctx.Done():
			return Result{}, ctx.Err()
		}
		count.Add(1)
		return Result{}, nil
	})
	r := newTestRunner(t, c, collect, &captureSink{})
	if e := r.RunOnce(context.Background()); e != nil {
		t.Fatal(e)
	}
	if count.Load() != 1000 || peak.Load() > 3 {
		t.Fatalf("count=%d peak=%d", count.Load(), peak.Load())
	}
}

func TestFailuresPanicTimeoutAndBadRecordsStayIsolated(t *testing.T) {
	cases := map[string]Collector{
		"panic":   CollectorFunc(func(context.Context, Request) (Result, error) { panic("private value") }),
		"timeout": CollectorFunc(func(ctx context.Context, _ Request) (Result, error) { <-ctx.Done(); return Result{}, ctx.Err() }),
		"duplicate": CollectorFunc(func(context.Context, Request) (Result, error) {
			return Result{Records: []Record{{ID: "x"}, {ID: "x"}}}, nil
		}),
		"overflow": CollectorFunc(func(context.Context, Request) (Result, error) { return Result{Records: make([]Record, 10001)}, nil }),
	}
	for name, collect := range cases {
		t.Run(name, func(t *testing.T) {
			c := testConfig()
			s := c.Schedules[Services]
			s.Timeout = Duration(10 * time.Millisecond)
			c.Schedules[Services] = s
			out := &captureSink{}
			r := newTestRunner(t, c, collect, out)
			if e := r.RunOnce(context.Background()); e == nil {
				t.Fatal("failure hidden")
			}
			if out.last().Health.Status != "failed" {
				t.Fatal("health not failed")
			}
		})
	}
}

func TestUncollectedVCenterGuestShipsNoFailedBatch(t *testing.T) {
	c := testConfig()
	c.Targets[0].ID, c.Targets[0].Labels = VCenterVMIDPrefix+"abc", map[string]string{OriginLabel: OriginVCenterVM}
	out := &captureSink{}
	r := newTestRunner(t, c, CollectorFunc(func(context.Context, Request) (Result, error) { return Result{}, errors.New("unreachable") }), out)
	if err := r.RunOnce(context.Background()); err == nil {
		t.Fatal("failure hidden")
	}
	if len(out.batches) != 0 {
		t.Fatalf("a vCenter guest that was never collected shipped %+v", out.batches)
	}
}

func TestRunStopsAndRejectsConcurrentRun(t *testing.T) {
	c := testConfig()
	started := make(chan struct{})
	collect := CollectorFunc(func(ctx context.Context, _ Request) (Result, error) {
		close(started)
		<-ctx.Done()
		return Result{}, ctx.Err()
	})
	r := newTestRunner(t, c, collect, &captureSink{})
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- r.Run(ctx) }()
	<-started
	if err := r.RunOnce(context.Background()); err == nil {
		t.Fatal("concurrent run accepted")
	}
	cancel()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("shutdown hung")
	}
}

func TestCollectionFailurePreservesSafeStatusAndCause(t *testing.T) {
	secret := errors.New("private server response")
	failure := &CollectionError{Code: "permission_denied", Message: "Permission denied for Security log.", Cause: secret}
	if !errors.Is(failure, secret) {
		t.Fatal("cause lost")
	}
	output := &captureSink{}
	runner := newTestRunner(t, testConfig(), CollectorFunc(func(context.Context, Request) (Result, error) { return Result{}, failure }), output)
	if err := runner.RunOnce(context.Background()); err == nil {
		t.Fatal("failure hidden")
	}
	batch := output.last()
	if batch.Health.Code != "permission_denied" || batch.Health.Message != failure.Message || runner.Status()[0].Message != failure.Message {
		t.Fatalf("status lost: %+v", batch.Health)
	}
	data, _ := json.Marshal(batch)
	if strings.Contains(string(data), "private server response") {
		t.Fatal("private error leaked")
	}
}

func TestCollectionErrorClassificationIsSpecificAndBounded(t *testing.T) {
	for text, code := range map[string]string{"Attempted to perform an unauthorized operation": "permission_denied", "Process should have elevated status": "permission_denied", "requires an executor": "dependency_missing", "not implemented yet": "unsupported", "arbitrary private response": "collection_failed"} {
		failure := ClassifyCollectionError(errors.New(text))
		if failure.Code != code || failure.Message == "" {
			t.Fatalf("%q: %+v", text, failure)
		}
	}
}

func TestCollectionErrorHandlesNil(t *testing.T) {
	var typed *CollectionError
	for _, err := range []error{nil, typed} {
		failure := ClassifyCollectionError(err)
		if failure.Code != "collection_failed" || failure.Message == "" {
			t.Fatalf("invalid nil classification: %+v", failure)
		}
	}
}

func TestMeasuredMetricsRemainVisibleWithChangesOnly(t *testing.T) {
	old := taskState{}
	for i := 0; i < 2; i++ {
		var records []Record
		var err error
		old, records, _, err = prepareState(old, Result{Records: []Record{{ID: "vm", Attributes: map[string]any{"state": "running"}, Metrics: map[string]Metric{"cpu": {Value: float64(i), Type: "gauge", Unit: "%"}}}}}, true, 10)
		if err != nil || len(records) != 1 {
			t.Fatal("measured metrics were suppressed")
		}
	}
}
func TestPanickingSinkDoesNotEscapeFailureHealth(t *testing.T) {
	r := newTestRunner(t, testConfig(), CollectorFunc(func(context.Context, Request) (Result, error) { return Result{}, nil }), SinkFunc(func(context.Context, Batch) error { panic("secret") }))
	if err := r.RunOnce(context.Background()); err == nil {
		t.Fatal("sink panic hidden")
	}
	if r.Status()[0].Code != "delivery_failed" {
		t.Fatal(r.Status())
	}
}
func TestShutdownTimeoutPreventsReentryUntilOldWorkerExits(t *testing.T) {
	c := testConfig()
	c.Limits.ShutdownTimeout = Duration(5 * time.Millisecond)
	release := make(chan struct{})
	started := make(chan struct{})
	var calls atomic.Int32
	collect := CollectorFunc(func(context.Context, Request) (Result, error) {
		if calls.Add(1) == 1 {
			close(started)
		}
		<-release
		return Result{Records: []Record{{ID: "late"}}}, nil
	})
	r := newTestRunner(t, c, collect, &captureSink{})
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- r.RunOnce(ctx) }()
	<-started
	cancel()
	if err := <-done; err == nil {
		t.Fatal("shutdown timeout hidden")
	}
	if err := r.RunOnce(context.Background()); err == nil {
		t.Fatal("accepted overlapping run")
	}
	close(release)
	deadline := time.Now().Add(time.Second)
	for r.running.Load() && time.Now().Before(deadline) {
		time.Sleep(time.Millisecond)
	}
	if r.running.Load() {
		t.Fatal("runner did not recover after old worker exited")
	}
	if len(r.states) > 0 {
		t.Fatal("late result committed after cancellation")
	}
}
func TestPersistedStateCorruptionIsVisible(t *testing.T) {
	c := testConfig()
	c.StatePath = t.TempDir() + "/state"
	if err := os.WriteFile(c.StatePath, []byte("{corrupt"), 0600); err != nil {
		t.Fatal(err)
	}
	_, err := New(c, map[Group]Collector{Services: CollectorFunc(func(context.Context, Request) (Result, error) { return Result{}, nil })}, &captureSink{})
	if err == nil {
		t.Fatal("corrupt persisted state was silently accepted")
	}
}

func TestHeapAdmissionLimitStopsNewCollection(t *testing.T) {
	c := testConfig()
	c.Limits.MaxHeapBytes = 1
	var calls atomic.Int32
	r := newTestRunner(t, c, CollectorFunc(func(context.Context, Request) (Result, error) { calls.Add(1); return Result{}, nil }), &captureSink{})
	if r.RunOnce(context.Background()) == nil || calls.Load() != 0 || r.Status()[0].Code != "memory_pressure" {
		t.Fatal("heap admission guard failed")
	}
}

func vsphereConfig(targets ...Target) Config {
	c := DefaultConfig()
	c.CollectorID = "test"
	c.Credentials.VSphere = []string{"V"}
	for _, t := range targets {
		t.OS, t.Transport, t.Groups = "esxi", "vsphere", []Group{Hypervisor}
		c.Targets = append(c.Targets, t)
	}
	return c
}

func TestVCenterManagedPollShipsNothingAndIsNoFailure(t *testing.T) {
	c := vsphereConfig(Target{ID: "esx", Address: "10.0.0.4"})
	out := &captureSink{}
	answer := ErrVCenterManaged
	r, err := New(c, map[Group]Collector{Hypervisor: CollectorFunc(func(context.Context, Request) (Result, error) { return Result{}, answer })}, out,
		WithLogger(slog.New(slog.NewTextHandler(io.Discard, nil))))
	if err != nil {
		t.Fatal(err)
	}
	for _, code := range []string{"vcenter_managed", "vcenter_pending"} {
		if code == "vcenter_pending" {
			answer = fmt.Errorf("admit: %w", ErrVCenterPending)
		}
		if err := r.RunOnce(context.Background()); err != nil {
			t.Fatalf("%s counted as a failure: %v", code, err)
		}
		status := r.Status()[0]
		if len(out.batches) != 0 || status.Code != code || status.ConsecutiveFailures != 0 || r.Summary().Failing != 0 || status.Message == "" {
			t.Fatalf("%s: batches %d, status %+v", code, len(out.batches), status)
		}
	}
}

func TestVSphereOwnershipPersistsForMonitoredTargetsOnly(t *testing.T) {
	save, restore := SaveVSphereOwnership, RestoreVSphereOwnership
	t.Cleanup(func() { SaveVSphereOwnership, RestoreVSphereOwnership = save, restore })
	owned := json.RawMessage(`{"hosts":{"vc":["10.0.0.4"]}}`)
	var gotSaved json.RawMessage
	var gotTargets []string
	SaveVSphereOwnership = func() json.RawMessage { return owned }
	RestoreVSphereOwnership = func(saved json.RawMessage, targets []string) { gotSaved, gotTargets = saved, targets }
	never := CollectorFunc(func(context.Context, Request) (Result, error) { return Result{}, nil })
	start := func(c Config) *Runner {
		t.Helper()
		r, err := New(c, map[Group]Collector{Hypervisor: never}, &captureSink{}, WithLogger(slog.New(slog.NewTextHandler(io.Discard, nil))))
		if err != nil {
			t.Fatal(err)
		}
		return r
	}
	c := vsphereConfig(Target{ID: "vc", Address: "10.0.0.3"}, Target{ID: "esx", Address: "10.0.0.4"}, Target{ID: "old", Address: "10.0.0.9"})
	c.ExcludeDevices = []string{"10.0.0.9"}
	c.StatePath = filepath.Join(t.TempDir(), "state.json")
	r := start(c)
	if gotSaved != nil || strings.Join(gotTargets, ",") != "vc,esx" {
		t.Fatalf("first start: %s %v", gotSaved, gotTargets)
	}
	if err := r.saveState(); err != nil {
		t.Fatal(err)
	}
	start(c)
	if string(gotSaved) != string(owned) || strings.Join(gotTargets, ",") != "vc,esx" {
		t.Fatalf("restart: %s %v", gotSaved, gotTargets)
	}
	// The committed state format still loads it: ownership rides in a States entry no task has.
	data, err := os.ReadFile(c.StatePath)
	if err != nil {
		t.Fatal(err)
	}
	var committed struct {
		Version     int                  `json:"version"`
		States      map[string]taskState `json:"states"`
		Credentials map[string]string    `json:"credentials,omitempty"`
	}
	d := json.NewDecoder(bytes.NewReader(data))
	d.DisallowUnknownFields()
	if err := d.Decode(&committed); err != nil || string(committed.States[vsphereStateKey].Cursor) != string(owned) {
		t.Fatalf("state file %s: %v", data, err)
	}
	gotSaved = nil
	if err := os.WriteFile(c.StatePath, []byte(`{"version":1,"states":{},"vsphere":`+string(owned)+`}`), 0600); err != nil {
		t.Fatal(err)
	}
	start(c)
	if string(gotSaved) != string(owned) {
		t.Fatalf("top-level ownership not restored: %s", gotSaved)
	}
	c.Targets = c.Targets[1:] // the vCenter removed from monitoring
	start(c)
	if strings.Join(gotTargets, ",") != "esx" {
		t.Fatalf("after removal: %v", gotTargets)
	}
}

func fakeLocalVCenter(t *testing.T, local LocalAppliance, ok bool) {
	t.Helper()
	saved := DetectLocalVCenter
	DetectLocalVCenter = func() (LocalAppliance, bool) { return local, ok }
	t.Cleanup(func() { DetectLocalVCenter = saved })
}

func TestLocalVCenterApplianceMonitorsItself(t *testing.T) {
	appliance := LocalAppliance{Endpoint: "vcsa.lab", Names: []string{"10.0.0.8", "localhost", "vcsa.lab"}}
	fakeLocalVCenter(t, appliance, true)
	c := DefaultConfig()
	c.CollectorID = "test"
	c.Credentials.Linux = []string{"ROOT"}
	if err := c.Validate(); err != nil {
		t.Fatalf("a config without targets is refused on an appliance: %v", err)
	}
	out := &captureSink{}
	collectors := map[Group]Collector{}
	for _, g := range Groups {
		collectors[g] = CollectorFunc(func(_ context.Context, req Request) (Result, error) {
			if req.Group == Hypervisor && req.Target.Transport == "vsphere" {
				return Result{}, &CollectionError{Code: "credentials_unavailable", Message: "no vSphere login"}
			}
			return Result{Records: []Record{{ID: "host", Metrics: map[string]Metric{"uptime": {Value: 1, Unit: "s", Type: "gauge"}}}}}, nil
		})
	}
	r, err := New(c, collectors, out, WithLogger(slog.New(slog.NewTextHandler(io.Discard, nil))))
	if err != nil {
		t.Fatal(err)
	}
	groups := map[string][]Group{}
	for _, task := range r.tasks {
		groups[task.target.ID] = append(groups[task.target.ID], task.group)
		switch task.target.ID {
		case "vcsa.lab":
			if !task.target.IsLocalVCenter() || task.target.Transport != "vsphere" || task.target.Class != asset.VirtualizationManager ||
				len(task.target.CredentialRefs) != 0 || len(task.target.ApplianceCredentialRefs) != 0 {
				t.Fatalf("vCenter target %+v", task.target)
			}
		case "local":
			if task.target.Resource != "vcsa.lab" || task.target.Transport != "local" || task.target.OS != "linux" || task.target.Address != "vcsa.lab" ||
				task.target.Options.Hypervisor != HypervisorVCenterAppliance {
				t.Fatalf("appliance OS target %+v", task.target)
			}
		default:
			t.Fatalf("unexpected target %+v", task.target)
		}
	}
	if !slices.Equal(groups["vcsa.lab"], []Group{Hypervisor}) || !slices.Equal(groups["local"], []Group{System, Storage, Network, Processes, Services, Hypervisor}) {
		t.Fatalf("tasks %v", groups)
	}
	_ = r.RunOnce(context.Background())
	shipped := map[string]Batch{}
	for _, b := range out.batches {
		shipped[b.Target.ID+"/"+string(b.Group)] = b
	}
	for _, key := range []string{"local/system", "local/hypervisor"} {
		if b := shipped[key]; b.Health.Status != "ok" || b.Target.Resource != "vcsa.lab" {
			t.Fatalf("%s is not monitored while the vCenter API fails: %+v", key, b)
		}
	}
	if b := shipped["vcsa.lab/hypervisor"]; b.Health.Code != "credentials_unavailable" || b.Target.Resource != "vcsa.lab" {
		t.Fatalf("vCenter batch %+v", b)
	}
}
