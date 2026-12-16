package hostmonitor

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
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
