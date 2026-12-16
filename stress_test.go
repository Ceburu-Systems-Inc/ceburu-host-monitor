package hostmonitor

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"math"
	"runtime"
	"sync/atomic"
	"testing"
	"time"
)

func TestFleetTenThousandTargetsBoundedMemory(t *testing.T) {
	c := testConfig()
	c.Targets = nil
	c.Limits.Workers = 8
	c.Limits.ProtocolWorkers = map[string]int{"ssh": 4, "winrm": 4}
	c.Limits.MaxHeapBytes = 0
	c.Credentials = CredentialPools{Linux: []string{"fixture"}, Windows: []string{"fixture"}}
	for i := 0; i < 10000; i++ {
		protocol := "ssh"
		osName := "linux"
		if i%2 == 0 {
			protocol = "winrm"
			osName = "windows"
		}
		c.Targets = append(c.Targets, Target{ID: fmt.Sprint(i), Address: "192.0.2.1", OS: osName, Transport: protocol, Groups: []Group{Services}})
	}
	var active, peak atomic.Int32
	collect := CollectorFunc(func(context.Context, Request) (Result, error) {
		n := active.Add(1)
		defer active.Add(-1)
		for old := peak.Load(); n > old && !peak.CompareAndSwap(old, n); old = peak.Load() {
		}
		return Result{Records: []Record{{ID: "one", Attributes: map[string]any{"state": "running"}}, {ID: "two", Attributes: map[string]any{"state": "stopped"}}}}, nil
	})
	sink := SinkFunc(func(context.Context, Batch) error { return nil })
	runtime.GC()
	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)
	start := time.Now()
	r := newTestRunner(t, c, collect, sink)
	if err := r.RunOnce(context.Background()); err != nil {
		t.Fatal(err)
	}
	runtime.ReadMemStats(&after)
	retained := int64(after.HeapAlloc) - int64(before.HeapAlloc)
	if retained > 96<<20 {
		t.Fatalf("heap growth too high: %d", retained)
	}
	if peak.Load() > 8 {
		t.Fatal("worker limit exceeded")
	}
	if r.entryCount != 20000 {
		t.Fatalf("state count %d", r.entryCount)
	}
	t.Logf("targets=10000 workers=8 records=20000 elapsed=%s heap_growth_bytes=%d peak_collectors=%d", time.Since(start), retained, peak.Load())
}

func TestInvalidMetricsAndCapacityDoNotAdvanceState(t *testing.T) {
	for _, name := range []string{"nan", "infinity", "state_entries", "state_bytes", "batch_bytes", "bad_cursor"} {
		t.Run(name, func(t *testing.T) {
			c := testConfig()
			result := Result{Records: []Record{{ID: "x", Attributes: map[string]any{"value": "initial"}}}}
			s := &captureSink{}
			r := newTestRunner(t, c, CollectorFunc(func(context.Context, Request) (Result, error) { return result, nil }), s)
			if e := r.RunOnce(context.Background()); e != nil {
				t.Fatal(e)
			}
			switch name {
			case "nan":
				result.Records[0].Metrics = map[string]Metric{"bad": {Value: math.NaN(), Type: "gauge", Unit: "1"}}
			case "infinity":
				result.Records[0].Metrics = map[string]Metric{"bad": {Value: math.Inf(1), Type: "gauge", Unit: "1"}}
			case "state_entries":
				r.config.Limits.MaxStateEntries = 1
				result.Records = append(result.Records, Record{ID: "y"})
			case "state_bytes":
				r.config.Limits.MaxStateBytes = 1
				result.Records = append(result.Records, Record{ID: "y"})
			case "batch_bytes":
				r.config.Limits.MaxBatchBytes = 1
			case "bad_cursor":
				result.Cursor = []byte(`invalid`)
			}
			if e := r.RunOnce(context.Background()); e == nil {
				t.Fatal("invalid result accepted")
			}
			if len(r.states[r.tasks[0].key].Entries) != 1 {
				t.Fatal("failed result altered state")
			}
		})
	}
}

func TestPartialInventoryEventuallyRemovesOnlyAfterCompletePoll(t *testing.T) {
	previous := taskState{Initialized: true, Entries: map[string]string{"old": "fingerprint"}}
	next, _, changes, e := prepareState(previous, Result{Partial: true}, true, 10)
	if e != nil || len(changes) > 0 || len(next.Entries) != 1 {
		t.Fatal("partial inventory removed record")
	}
	_, _, changes, e = prepareState(next, Result{}, true, 10)
	if e != nil || len(changes) != 1 || changes[0].Operation != "removed" {
		t.Fatal("complete poll did not remove old record")
	}
}

func TestCollectorCannotChangeParentRuntimeLimits(t *testing.T) {
	old := runtime.GOMAXPROCS(0)
	c := testConfig()
	r := newTestRunner(t, c, CollectorFunc(func(context.Context, Request) (Result, error) { return Result{}, nil }), &captureSink{})
	r.RunOnce(context.Background())
	if runtime.GOMAXPROCS(0) != old {
		t.Fatal("library modified process-global CPU setting")
	}
}

// BenchmarkFleetPoll measures the runner's own cost per poll (scheduling, change hashing, state,
// batch encoding) with the collector and sink stubbed out. One op is one full fleet sweep:
// 1,000 targets x (system: 1 record with 8 metrics, every poll) + (services: 300 records, changes only).
func BenchmarkFleetPoll(b *testing.B) {
	c := DefaultConfig()
	c.CollectorID = "bench"
	c.Limits.MaxHeapBytes = 0
	c.Credentials = CredentialPools{Linux: []string{"fixture"}, Windows: []string{"fixture"}}
	for i := range 1000 {
		c.Targets = append(c.Targets, Target{ID: fmt.Sprint("host-", i), OS: "linux", Transport: "local", Groups: []Group{System, Services}})
	}
	system := Result{Records: []Record{{ID: "host", Attributes: map[string]any{"hostname": "h", "os": "linux"}, Metrics: map[string]Metric{}}}}
	for _, name := range []string{"cpu_percent", "memory_used", "memory_available", "memory_total", "uptime", "cpu_user", "cpu_system", "cpu_idle"} {
		system.Records[0].Metrics[name] = Metric{Value: 42, Unit: "1", Type: "gauge"}
	}
	services := Result{}
	for i := range 300 {
		services.Records = append(services.Records, Record{ID: fmt.Sprint("svc-", i), Attributes: map[string]any{"name": fmt.Sprint("svc-", i), "state": "running", "start_mode": "auto"}})
	}
	var encoded atomic.Int64
	sink := SinkFunc(func(_ context.Context, batch Batch) error {
		data, err := json.Marshal(batch) // stands in for the JSONL/HTTP encoder
		encoded.Add(int64(len(data)))
		return err
	})
	collectors := map[Group]Collector{
		System:   CollectorFunc(func(context.Context, Request) (Result, error) { return system, nil }),
		Services: CollectorFunc(func(context.Context, Request) (Result, error) { return services, nil }),
	}
	r, err := New(c, collectors, sink, WithLogger(slog.New(slog.NewTextHandler(io.Discard, nil))))
	if err != nil {
		b.Fatal(err)
	}
	if err = r.RunOnce(context.Background()); err != nil { // baseline poll: every service is new
		b.Fatal(err)
	}
	encoded.Store(0)
	b.ResetTimer()
	for b.Loop() {
		if err = r.RunOnce(context.Background()); err != nil {
			b.Fatal(err)
		}
	}
	polls := float64(b.N * 2000)
	b.ReportMetric(float64(b.Elapsed().Microseconds())/polls, "µs/poll")
	b.ReportMetric(float64(encoded.Load())/polls, "bytes/poll")
}
