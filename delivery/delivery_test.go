package delivery

import (
	"compress/gzip"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	hostmonitor "github.com/Ceburu-Systems-Inc/ceburu-host-monitor"
)

func batch(id string) hostmonitor.Batch {
	return hostmonitor.Batch{SchemaVersion: hostmonitor.SchemaVersion, ID: id, ObservedAt: time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC), Group: hostmonitor.Files, Records: []hostmonitor.Record{{ID: "host", Attributes: map[string]any{"name": "machine"}}}}
}
func limits() SpoolLimits {
	return SpoolLimits{MaxBytes: 1 << 20, MaxFiles: 100, MaxAge: time.Hour, RetryMin: 10 * time.Millisecond, RetryMax: 50 * time.Millisecond, MaxBatchBytes: 64 << 10}
}

func TestHTTPGzipTokenAndShape(t *testing.T) {
	var got hostmonitor.Batch
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer ephemeral" || r.Header.Get("Content-Type") != "application/json" {
			t.Error("missing headers")
		}
		z, e := gzip.NewReader(r.Body)
		if e != nil {
			t.Error(e)
			return
		}
		defer z.Close()
		if e = json.NewDecoder(z).Decode(&got); e != nil {
			t.Error(e)
		}
		w.WriteHeader(204)
	}))
	defer srv.Close()
	if _, e := NewHTTP(HTTPConfig{URL: srv.URL}); e == nil {
		t.Fatal("HTTP needs opt-in")
	}
	h, e := NewHTTP(HTTPConfig{URL: srv.URL, AllowHTTP: true, Gzip: true, Token: func(context.Context) (string, error) { return "ephemeral", nil }})
	if e != nil {
		t.Fatal(e)
	}
	if e = h.Write(context.Background(), batch("stable")); e != nil {
		t.Fatal(e)
	}
	if got.ID != "stable" || len(got.Records) != 1 {
		t.Fatalf("shape changed: %+v", got)
	}
}

func TestHTTPBoundsCancellationTLSAndRedirect(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(204) }))
	defer srv.Close()
	h, e := NewHTTP(HTTPConfig{URL: srv.URL})
	if e != nil {
		t.Fatal(e)
	}
	if e = h.Write(context.Background(), batch("tls")); e == nil {
		t.Fatal("untrusted TLS accepted")
	}
	h, e = NewHTTP(HTTPConfig{URL: srv.URL, Client: srv.Client(), MaxBatchBytes: 512})
	if e != nil {
		t.Fatal(e)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if e = h.Write(ctx, batch("cancel")); !errors.Is(e, context.Canceled) {
		t.Fatalf("cancel: %v", e)
	}
	b := batch("oversize")
	b.Records[0].Attributes["huge"] = strings.Repeat("x", 1024)
	if e = h.Write(context.Background(), b); e == nil {
		t.Fatal("oversized batch accepted")
	}
	var leaked atomic.Bool
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { leaked.Store(true) }))
	defer target.Close()
	redirect := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { http.Redirect(w, r, target.URL, 307) }))
	defer redirect.Close()
	h, e = NewHTTP(HTTPConfig{URL: redirect.URL, AllowHTTP: true})
	if e != nil {
		t.Fatal(e)
	}
	if e = h.Write(context.Background(), batch("redirect")); e == nil || leaked.Load() {
		t.Fatal("redirect followed")
	}
}

func TestJSONLRotationAndConcurrentWrites(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "output.jsonl")
	data, _ := json.Marshal(batch("one"))
	size := int64(len(data) + 1)
	j, e := NewJSONL(p, size*2, 3)
	if e != nil {
		t.Fatal(e)
	}
	var wg sync.WaitGroup
	for i := 0; i < 20; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if e := j.Write(context.Background(), batch("one")); e != nil {
				t.Error(e)
			}
		}()
	}
	wg.Wait()
	if e = j.Close(); e != nil {
		t.Fatal(e)
	}
	entries, e := os.ReadDir(dir)
	if e != nil {
		t.Fatal(e)
	}
	if len(entries) != 3 {
		t.Fatalf("files %d", len(entries))
	}
	for _, entry := range entries {
		v, e := os.ReadFile(filepath.Join(dir, entry.Name()))
		if e != nil {
			t.Fatal(e)
		}
		if int64(len(v)) > size*2 {
			t.Fatal("rotation exceeded bytes")
		}
		for _, line := range strings.Split(strings.TrimSpace(string(v)), "\n") {
			var b hostmonitor.Batch
			if e = json.Unmarshal([]byte(line), &b); e != nil {
				t.Fatal(e)
			}
		}
	}
	if e = j.Write(context.Background(), batch("closed")); e == nil {
		t.Fatal("closed writer accepted")
	}
}

func TestSpoolOutageRestartIdleReplayAndExactShape(t *testing.T) {
	dir := t.TempDir()
	var up atomic.Bool
	var received atomic.Int32
	want, _ := json.Marshal(batch("same-id"))
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !up.Load() {
			w.Header().Set("Retry-After", "10000")
			w.WriteHeader(503)
			return
		}
		got, _ := io.ReadAll(r.Body)
		if string(got) != string(want) {
			t.Errorf("replay shape differs: %s", got)
		}
		received.Add(1)
		w.WriteHeader(204)
	}))
	defer srv.Close()
	h, e := NewHTTP(HTTPConfig{URL: srv.URL, AllowHTTP: true})
	if e != nil {
		t.Fatal(e)
	}
	s, e := NewSpool(dir, limits(), h)
	if e != nil {
		t.Fatal(e)
	}
	if e = s.Write(context.Background(), batch("same-id")); e != nil {
		t.Fatal(e)
	}
	if s.Pending().Files != 1 {
		t.Fatal("not persisted")
	}
	s, e = NewSpool(dir, limits(), h)
	if e != nil {
		t.Fatal(e)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- s.Run(ctx) }()
	time.Sleep(30 * time.Millisecond)
	up.Store(true)
	deadline := time.After(2 * time.Second)
	for s.Pending().Files != 0 {
		select {
		case <-deadline:
			t.Fatal("idle replay failed or Retry-After uncapped")
		default:
			time.Sleep(5 * time.Millisecond)
		}
	}
	cancel()
	if e = <-done; !errors.Is(e, context.Canceled) {
		t.Fatal(e)
	}
	if received.Load() != 1 {
		t.Fatalf("delivered %d", received.Load())
	}
}

func TestSpoolDropsOldestWhenFullExpiredOrCorrupt(t *testing.T) {
	dir := t.TempDir()
	l := limits()
	l.MaxFiles = 1
	sink := hostmonitor.SinkFunc(func(context.Context, hostmonitor.Batch) error { return errors.New("offline") })
	s, e := NewSpool(dir, l, sink)
	if e != nil {
		t.Fatal(e)
	}
	if e = s.Write(context.Background(), batch("first")); e != nil {
		t.Fatal(e)
	}
	if e = s.Write(context.Background(), batch("second")); e != nil {
		t.Fatal("full spool must drop its oldest batch, not refuse new data:", e)
	}
	if st := s.Pending(); st.Files != 1 || st.Dropped != 1 {
		t.Fatalf("stats %+v", st)
	}
	files, _ := os.ReadDir(dir)
	data, _ := os.ReadFile(filepath.Join(dir, files[0].Name()))
	if !strings.Contains(string(data), `"second"`) {
		t.Fatal("kept the older batch")
	}
	l.MaxAge = time.Nanosecond
	if s, e = NewSpool(dir, l, sink); e != nil || s.Pending().Files != 0 || s.Pending().Dropped != 1 {
		t.Fatalf("expired batch not dropped at start: %v %+v", e, s.Pending())
	}
	if e = os.WriteFile(filepath.Join(dir, "00000000000000000001-broken.json"), []byte("broken"), 0600); e != nil {
		t.Fatal(e)
	}
	delivered := hostmonitor.SinkFunc(func(context.Context, hostmonitor.Batch) error { return nil })
	if s, e = NewSpool(dir, limits(), delivered); e != nil {
		t.Fatal("corrupt file must not stop the spool:", e)
	}
	if e = s.Write(context.Background(), batch("after")); e != nil {
		t.Fatal(e)
	}
	ctx, cancel := context.WithCancel(context.Background())
	go func() {
		for s.Pending().Files != 0 {
			time.Sleep(5 * time.Millisecond)
		}
		cancel()
	}()
	_ = s.Run(ctx)
	if st := s.Pending(); st.Corrupt != 1 || st.Sent != 1 {
		t.Fatalf("corrupt file not skipped: %+v", st)
	}
}

func TestSpoolCancellationAndBatchByteLimit(t *testing.T) {
	s, e := NewSpool(t.TempDir(), limits(), hostmonitor.SinkFunc(func(ctx context.Context, b hostmonitor.Batch) error { <-ctx.Done(); return ctx.Err() }))
	if e != nil {
		t.Fatal(e)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if e = s.Write(ctx, batch("canceled")); !errors.Is(e, context.Canceled) {
		t.Fatal(e)
	}
	b := batch("big")
	b.Records[0].Attributes["huge"] = strings.Repeat("a", 100000)
	if e = s.Write(context.Background(), b); e == nil {
		t.Fatal("batch bound ignored")
	}
	if s.Pending().Files != 0 {
		t.Fatal("rejected batch persisted")
	}
}

func TestHTTPRejectsInsecureClientAndRefreshesCredentials(t *testing.T) {
	if _, err := NewHTTP(HTTPConfig{URL: "https://example.invalid", Client: &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}}}}); err == nil {
		t.Fatal("insecure TLS client accepted")
	}
	var calls atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer rotated" {
			t.Error("stale credential")
		}
		w.WriteHeader(204)
	}))
	defer server.Close()
	h, err := NewHTTP(HTTPConfig{URL: server.URL, AllowHTTP: true, Token: func(context.Context) (string, error) { calls.Add(1); return "rotated", nil }})
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 2; i++ {
		if err = h.Write(context.Background(), batch("credential")); err != nil {
			t.Fatal(err)
		}
	}
	if calls.Load() != 2 {
		t.Fatal("provider not called on each send")
	}
}

func TestSpoolPreservesExactNumbersAndRetriesWithoutBusyLoop(t *testing.T) {
	var calls atomic.Int32
	var last hostmonitor.Batch
	sink := hostmonitor.SinkFunc(func(_ context.Context, b hostmonitor.Batch) error {
		last = b
		calls.Add(1)
		return errors.New("offline")
	})
	l := limits()
	l.RetryMin = 40 * time.Millisecond
	l.RetryMax = 80 * time.Millisecond
	s, err := NewSpool(t.TempDir(), l, sink)
	if err != nil {
		t.Fatal(err)
	}
	b := batch("precise")
	b.Records[0].Attributes["counter"] = uint64(18446744073709551615)
	if err = s.Write(context.Background(), b); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 160*time.Millisecond)
	defer cancel()
	if err = s.Run(ctx); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatal(err)
	}
	if calls.Load() < 2 || calls.Load() > 8 {
		t.Fatalf("retry attempts %d", calls.Load())
	}
	v, err := json.Marshal(last)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(v), "18446744073709551615") {
		t.Fatalf("precision lost: %s", v)
	}
	if s.Pending().Files != 1 {
		t.Fatal("failed batch removed")
	}
}

func TestJSONLRejectsOversizeAndCanceledWrite(t *testing.T) {
	p := filepath.Join(t.TempDir(), "out.jsonl")
	j, err := NewJSONL(p, 512, 1)
	if err != nil {
		t.Fatal(err)
	}
	defer j.Close()
	b := batch("large")
	b.Records[0].Attributes["huge"] = strings.Repeat("x", 1024)
	if err = j.Write(context.Background(), b); err == nil {
		t.Fatal("oversized write accepted")
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err = j.Write(ctx, batch("canceled")); !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
	v, err := os.ReadFile(p)
	if err != nil || len(v) != 0 {
		t.Fatalf("rejected writes changed output: %q %v", v, err)
	}
}

func TestSpoolByteCapDropsOldest(t *testing.T) {
	l := limits()
	l.MaxBatchBytes = 512
	l.MaxBytes = 512
	s, err := NewSpool(t.TempDir(), l, hostmonitor.SinkFunc(func(context.Context, hostmonitor.Batch) error { return nil }))
	if err != nil {
		t.Fatal(err)
	}
	for _, id := range []string{"first", "second"} {
		b := batch(id)
		b.Records[0].Attributes["padding"] = strings.Repeat("p", 100)
		if err = s.Write(context.Background(), b); err != nil {
			t.Fatalf("byte cap must evict, not refuse: %v", err)
		}
	}
	if st := s.Pending(); st.Files != 1 || st.Dropped != 1 || st.Bytes > 512 {
		t.Fatalf("stats %+v", st)
	}
}

func TestHTTPDefaultTransportAlwaysVerifiesTLS(t *testing.T) {
	original := http.DefaultTransport
	http.DefaultTransport = &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}}
	defer func() { http.DefaultTransport = original }()
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(204) }))
	defer server.Close()
	h, err := NewHTTP(HTTPConfig{URL: server.URL})
	if err != nil {
		t.Fatal(err)
	}
	if err = h.Write(context.Background(), batch("secure-default")); err == nil {
		t.Fatal("global insecure default transport bypassed verification")
	}
}

func TestSpoolRestartPreservesAcceptedBatchWithAbandonedTemp(t *testing.T) {
	dir := t.TempDir()
	down := hostmonitor.SinkFunc(func(context.Context, hostmonitor.Batch) error { return nil })
	l := limits()
	l.MaxFiles = 1
	s, err := NewSpool(dir, l, down)
	if err != nil {
		t.Fatal(err)
	}
	if err = s.Write(context.Background(), batch("accepted")); err != nil {
		t.Fatal(err)
	}
	temp := filepath.Join(dir, ".00000000000000000001-00000000000000000000000000000001.json.tmp")
	if err = os.WriteFile(temp, []byte("incomplete"), 0600); err != nil {
		t.Fatal(err)
	}
	s, err = NewSpool(dir, l, down)
	if err != nil || s.Pending().Files != 1 {
		t.Fatalf("restart: %v", err)
	}
	if _, err = os.Stat(temp); !os.IsNotExist(err) {
		t.Fatal("abandoned temp not cleaned")
	}
}

// Batching combines queued batches into one request: by size, by timeout, and as NDJSON or OTLP.
func TestSpoolBatchesQueuedBatchesIntoOneRequest(t *testing.T) {
	for _, format := range []string{"json", "otlp_json"} {
		t.Run(format, func(t *testing.T) {
			var mu sync.Mutex
			var bodies []string
			var types, ids []string
			var calls atomic.Int32
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				body, _ := io.ReadAll(r.Body)
				mu.Lock()
				bodies, types, ids = append(bodies, string(body)), append(types, r.Header.Get("Content-Type")), append(ids, r.Header.Get("X-Ceburu-Batch-ID"))
				mu.Unlock()
				if calls.Add(1) == 1 && format == "otlp_json" {
					w.WriteHeader(400) // a refused combined request falls back to one request per batch
					return
				}
				if format == "otlp_json" {
					w.Header().Set("Content-Type", "application/json")
					_, _ = w.Write([]byte("{}"))
				}
			}))
			defer server.Close()
			sender, err := NewHTTP(HTTPConfig{URL: server.URL, AllowHTTP: true, Format: format})
			if err != nil {
				t.Fatal(err)
			}
			l := limits()
			l.BatchSize, l.BatchTimeout = 3, 150*time.Millisecond
			s, err := NewSpool(t.TempDir(), l, sender)
			if err != nil {
				t.Fatal(err)
			}
			for _, id := range []string{"a", "b", "c", "d"} {
				if err = s.Write(context.Background(), batch(id)); err != nil {
					t.Fatal(err)
				}
			}
			ctx, cancel := context.WithCancel(context.Background())
			done := make(chan error, 1)
			go func() { done <- s.Run(ctx) }()
			deadline := time.Now().Add(3 * time.Second)
			for s.Pending().Files != 0 && time.Now().Before(deadline) {
				time.Sleep(5 * time.Millisecond)
			}
			cancel()
			<-done
			mu.Lock()
			defer mu.Unlock()
			if st := s.Pending(); st.Files != 0 || st.Sent != 4 || st.Rejected != 0 {
				t.Fatalf("stats %+v", st)
			}
			if format == "json" {
				// a, b, c fill the size trigger; d goes alone after the timeout.
				if len(bodies) != 2 || ids[0] != "a,b,c" || types[0] != "application/x-ndjson" || strings.Count(bodies[0], "\n") != 2 || ids[1] != "d" || types[1] != "application/json" {
					t.Fatalf("requests %q %q", ids, types)
				}
				return
			}
			if len(bodies) != 5 || ids[0] != "a,b,c" || strings.Count(bodies[0], `"resource"`) != 3 || ids[1] != "a" || ids[4] != "d" {
				t.Fatalf("requests %q", ids)
			}
		})
	}
}

type faultyJSONLFile struct {
	*os.File
	mode   string
	fault  error
	failed bool
}

func (f *faultyJSONLFile) Write(data []byte) (int, error) {
	if !f.failed && f.mode != "sync" {
		f.failed = true
		n, err := f.File.Write(data[:len(data)/2])
		if err != nil {
			return n, err
		}
		if f.mode == "short" {
			return n, nil
		}
		return n, f.fault
	}
	return f.File.Write(data)
}

func (f *faultyJSONLFile) Sync() error {
	if !f.failed && f.mode == "sync" {
		f.failed = true
		return f.fault
	}
	return f.File.Sync()
}

func TestJSONLPausesThenReopensAfterIOFailure(t *testing.T) {
	for _, mode := range []string{"write", "short", "sync"} {
		t.Run(mode, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "out.jsonl")
			j, err := NewJSONL(path, 4096, 1)
			if err != nil {
				t.Fatal(err)
			}
			defer j.Close()
			j.file = &faultyJSONLFile{File: j.file.(*os.File), mode: mode, fault: errors.New("disk full")}
			if err = j.Write(context.Background(), batch("failed")); err == nil {
				t.Fatal("injected I/O failure accepted")
			}
			if err = j.Write(context.Background(), batch("during-backoff")); err == nil {
				t.Fatal("write accepted during the reopen backoff")
			}
			j.mu.Lock()
			j.retryAt = time.Time{} // the backoff has passed
			j.mu.Unlock()
			if err = j.Write(context.Background(), batch("later")); err != nil {
				t.Fatal("output did not recover:", err)
			}
			data, _ := os.ReadFile(path)
			lines := strings.Split(strings.TrimSuffix(string(data), "\n"), "\n")
			var last struct{ ID string }
			if json.Unmarshal([]byte(lines[len(lines)-1]), &last) != nil || last.ID != "later" {
				t.Fatalf("recovered row is not a clean line: %q", data)
			}
			if st := j.Stats(); st.WriteErrors != 1 || st.Written != 1 {
				t.Fatalf("stats %+v", st)
			}
		})
	}
}
