package delivery

import (
	"compress/gzip"
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	hm "github.com/Ceburu-Systems-Inc/ceburu-host-monitor"
	logs "go.opentelemetry.io/proto/otlp/collector/logs/v1"
	metrics "go.opentelemetry.io/proto/otlp/collector/metrics/v1"
	metricdata "go.opentelemetry.io/proto/otlp/metrics/v1"
	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/proto"
)

func TestOTLPFormatsGzipSplitAndSignals(t *testing.T) {
	for _, format := range []string{"otlp_json", "otlp_protobuf"} {
		t.Run(format, func(t *testing.T) {
			var logCount, metricCount, requests int
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				requests++
				if r.Header.Get("Content-Encoding") != "gzip" || r.ContentLength > 2048 {
					t.Error("gzip/wire limit not applied")
				}
				reader, err := gzip.NewReader(r.Body)
				if err != nil {
					t.Error(err)
					return
				}
				defer reader.Close()
				body, err := io.ReadAll(reader)
				if err != nil || len(body) > 2048 {
					t.Errorf("payload limit: %d, %v", len(body), err)
					return
				}
				var message proto.Message
				if r.URL.Path == "/tenant/v1/logs" {
					message = &logs.ExportLogsServiceRequest{}
				} else if r.URL.Path == "/tenant/v1/metrics" {
					message = &metrics.ExportMetricsServiceRequest{}
				} else {
					t.Errorf("path: %s", r.URL.Path)
					return
				}
				if format == "otlp_json" {
					if r.Header.Get("Content-Type") != "application/json" {
						t.Error("JSON type")
					}
					err = protojson.Unmarshal(body, message)
				} else {
					if r.Header.Get("Content-Type") != "application/x-protobuf" {
						t.Error("protobuf type")
					}
					err = proto.Unmarshal(body, message)
				}
				if err != nil {
					t.Error(err)
					return
				}
				switch value := message.(type) {
				case *logs.ExportLogsServiceRequest:
					items := value.ResourceLogs[0].ScopeLogs[0].LogRecords
					if len(items) > 2 {
						t.Error("too many log records")
					}
					logCount += len(items)
				case *metrics.ExportMetricsServiceRequest:
					n := 0
					for _, m := range value.ResourceMetrics[0].ScopeMetrics[0].Metrics {
						if m.GetGauge() != nil {
							n += len(m.GetGauge().DataPoints)
						} else if m.GetSum() != nil {
							n += len(m.GetSum().DataPoints)
						} else {
							t.Error("missing metric type")
						}
					}
					if n > 2 {
						t.Error("too many metric points")
					}
					metricCount += n
				}
				w.Header().Set("Content-Type", r.Header.Get("Content-Type"))
				if format == "otlp_json" {
					_, _ = w.Write([]byte(`{}`))
				}
			}))
			defer server.Close()
			sender, err := NewHTTP(HTTPConfig{URL: server.URL + "/tenant", AllowHTTP: true, Format: format, Gzip: true, MaxItems: 2, MaxPayloadBytes: 2048, MaxWireBytes: 2048})
			if err != nil {
				t.Fatal(err)
			}
			b := batch("otlp")
			b.CollectorID, b.Target.ID, b.Target.OS, b.Target.Transport = "probe", "stable-host", "linux", "ssh"
			b.Records = nil
			for i := 0; i < 5; i++ {
				b.Records = append(b.Records, hm.Record{ID: fmt.Sprint(i), Attributes: map[string]any{"state": "running"}, Metrics: map[string]hm.Metric{"cpu_seconds": {Value: float64(i), Type: "counter", Unit: "s"}}})
			}
			if err = sender.Write(context.Background(), b); err != nil {
				t.Fatal(err)
			}
			if logCount != 6 || metricCount != 5 || requests < 6 {
				t.Fatalf("logs=%d metrics=%d requests=%d", logCount, metricCount, requests)
			}
		})
	}
}

func TestOTLPReceiverOutcomesAndResponseBounds(t *testing.T) {
	for _, test := range []struct {
		name             string
		status           int
		body             string
		permanent, retry bool
	}{
		{"accepted", 200, `{}`, false, false},
		{"unknown fields", 200, `{"futureField":true}`, false, false},
		{"warning", 200, `{"partialSuccess":{"errorMessage":"server private detail"}}`, false, false},
		{"rejected", 200, `{"partialSuccess":{"rejectedLogRecords":"1","errorMessage":"server private detail"}}`, true, false},
		{"malformed", 200, `not a protobuf JSON object`, true, false},
		{"oversized gzip reply", 200, strings.Repeat("x", 2048), true, false},
		{"bad data", 400, `{}`, true, false},
		{"credentials", 401, `{}`, true, false},
		{"too large", 413, `{}`, true, false},
		{"throttle", 429, `{}`, false, true},
		{"outage", 503, `{}`, false, true},
	} {
		t.Run(test.name, func(t *testing.T) {
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Type", "application/json")
				w.Header().Set("Retry-After", "2")
				if test.name == "oversized gzip reply" {
					w.Header().Set("Content-Encoding", "gzip")
					writer := gzip.NewWriter(w)
					_, _ = writer.Write([]byte(test.body))
					_ = writer.Close()
					return
				}
				w.WriteHeader(test.status)
				_, _ = w.Write([]byte(test.body))
			}))
			defer server.Close()
			sender, err := NewHTTP(HTTPConfig{URL: server.URL, AllowHTTP: true, Format: "otlp_json", MaxResponseBytes: 1024})
			if err != nil {
				t.Fatal(err)
			}
			err = sender.Write(context.Background(), batch("reply"))
			var permanent *PermanentError
			var retry *HTTPError
			if errors.As(err, &permanent) != test.permanent || errors.As(err, &retry) != test.retry || !test.permanent && !test.retry && err != nil {
				t.Fatalf("outcome: %v", err)
			}
			if err != nil && strings.Contains(err.Error(), "private detail") {
				t.Fatal("server detail leaked")
			}
			if retry != nil && retry.RetryAfter != 2*time.Second {
				t.Fatal("Retry-After lost")
			}
		})
	}
}

func TestSpoolOTLPPartialRejectionIsDroppedAndNotRetried(t *testing.T) {
	var requests atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"partialSuccess":{"rejectedLogRecords":"1"}}`))
	}))
	defer server.Close()
	sender, err := NewHTTP(HTTPConfig{URL: server.URL, AllowHTTP: true, Format: "otlp_json", Gzip: true})
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	spool, err := NewSpool(dir, limits(), sender)
	if err != nil {
		t.Fatal(err)
	}
	if err = spool.Write(context.Background(), batch("partial")); err != nil {
		t.Fatal(err)
	}
	if requests.Load() != 0 {
		t.Fatal("preflight made a request")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 300*time.Millisecond)
	defer cancel()
	if err = spool.Run(ctx); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("a refused batch must not stop the drain: %v", err)
	}
	if st := spool.Pending(); requests.Load() != 1 || st.Files != 0 || st.Rejected != 1 {
		t.Fatalf("partial outcome retried or kept: requests=%d %+v", requests.Load(), st)
	}
	if err = spool.Write(context.Background(), batch("next")); err != nil {
		t.Fatal("spool must keep accepting after a refusal:", err)
	}
}

func TestHTTPWireLimitAndSpoolAdmission(t *testing.T) {
	var requests atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { requests.Add(1); w.WriteHeader(204) }))
	defer server.Close()
	sender, err := NewHTTP(HTTPConfig{URL: server.URL, AllowHTTP: true, Gzip: true, MaxPayloadBytes: 4096, MaxWireBytes: 256})
	if err != nil {
		t.Fatal(err)
	}
	data := make([]byte, 1024)
	if _, err = rand.Read(data); err != nil {
		t.Fatal(err)
	}
	b := batch("incompressible")
	b.Records[0].Attributes["random"] = base64.StdEncoding.EncodeToString(data)
	spool, err := NewSpool(t.TempDir(), limits(), sender)
	if err != nil {
		t.Fatal(err)
	}
	if err = spool.Write(context.Background(), b); err == nil || requests.Load() != 0 || spool.Pending().Files != 0 {
		t.Fatalf("unexportable work acknowledged: %v", err)
	}
}

func TestHTTPConcurrentRequestLimitAndWaitingCancellation(t *testing.T) {
	entered := make(chan struct{}, 10)
	release := make(chan struct{})
	var active, peak atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n := active.Add(1)
		defer active.Add(-1)
		for old := peak.Load(); n > old && !peak.CompareAndSwap(old, n); old = peak.Load() {
		}
		entered <- struct{}{}
		<-release
		w.WriteHeader(204)
	}))
	defer server.Close()
	sender, err := NewHTTP(HTTPConfig{URL: server.URL, AllowHTTP: true, MaxInFlight: 2})
	if err != nil {
		t.Fatal(err)
	}
	var wait sync.WaitGroup
	for i := 0; i < 2; i++ {
		wait.Add(1)
		go func() {
			defer wait.Done()
			if err := sender.Write(context.Background(), batch("active")); err != nil {
				t.Error(err)
			}
		}()
	}
	for i := 0; i < 2; i++ {
		select {
		case <-entered:
		case <-time.After(time.Second):
			close(release)
			t.Fatal("workers did not start")
		}
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
	defer cancel()
	err = sender.Write(ctx, batch("waiting"))
	close(release)
	wait.Wait()
	if !errors.Is(err, context.DeadlineExceeded) || peak.Load() > 2 {
		t.Fatalf("bound/cancel: %v, peak=%d", err, peak.Load())
	}
}

func TestOTLPHTTPSChangeHealthAndMetricMeaning(t *testing.T) {
	var values []*metricdata.Metric
	var bodies []string
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		data, err := io.ReadAll(r.Body)
		if err != nil {
			t.Error(err)
			return
		}
		if r.URL.Path == "/v1/logs" {
			var request logs.ExportLogsServiceRequest
			if err = proto.Unmarshal(data, &request); err != nil {
				t.Error(err)
				return
			}
			res := request.ResourceLogs[0]
			if res.Resource.Attributes[1].GetValue().GetStringValue() != "host-identity" {
				t.Error("host identity lost")
			}
			for _, record := range res.ScopeLogs[0].LogRecords {
				bodies = append(bodies, record.Body.GetStringValue())
			}
		} else {
			var request metrics.ExportMetricsServiceRequest
			if err = proto.Unmarshal(data, &request); err != nil {
				t.Error(err)
				return
			}
			values = append(values, request.ResourceMetrics[0].ScopeMetrics[0].Metrics...)
		}
		w.Header().Set("Content-Type", "application/x-protobuf")
	}))
	defer server.Close()
	sender, err := NewHTTP(HTTPConfig{URL: server.URL, Client: server.Client(), Format: "otlp_protobuf"})
	if err != nil {
		t.Fatal(err)
	}
	b := batch("meaning")
	b.Target.ID = "host-identity"
	b.Records[0].Attributes["precise"] = json.Number("18446744073709551615")
	b.Records[0].Metrics = map[string]hm.Metric{"used_bytes": {Value: 0, Unit: "By", Type: "gauge"}, "read_bytes": {Value: 42, Unit: "By", Type: "counter"}}
	b.Changes = []hm.Change{{ID: "host", Operation: "changed", Record: &b.Records[0]}, {ID: "old", Operation: "removed"}}
	if err = sender.Write(context.Background(), b); err != nil {
		t.Fatal(err)
	}
	if len(values) != 2 || len(bodies) != 4 || !strings.Contains(strings.Join(bodies, " "), "18446744073709551615") || !strings.Contains(strings.Join(bodies, " "), `"operation":"removed"`) {
		t.Fatalf("lost/duplicated content: points=%d logs=%d", len(values), len(bodies))
	}
	for _, m := range values {
		if m.Unit != "By" {
			t.Fatal("unit lost")
		}
		if m.GetGauge() != nil && (len(m.GetGauge().DataPoints) != 1 || m.GetGauge().DataPoints[0].GetAsDouble() != 0) {
			t.Fatal("measured zero lost")
		}
		if m.GetSum() != nil && (!m.GetSum().IsMonotonic || m.GetSum().AggregationTemporality != 2 || m.GetSum().DataPoints[0].GetAsDouble() != 42) {
			t.Fatal("counter meaning lost")
		}
	}
	b.Records = nil
	b.Changes = nil
	b.Health = hm.Health{Status: "failed", Code: "permission_denied"}
	values = nil
	bodies = nil
	if err = sender.Write(context.Background(), b); err != nil {
		t.Fatal(err)
	}
	if len(values) != 0 || len(bodies) != 1 || !strings.Contains(bodies[0], "permission_denied") {
		t.Fatal("failure produced invented metrics or lost health")
	}
}

func TestHTTPExactPayloadBoundary(t *testing.T) {
	b := batch("boundary")
	b.Records[0].Attributes["pad"] = strings.Repeat("p", 300)
	encoded, err := json.Marshal(b)
	if err != nil {
		t.Fatal(err)
	}
	var requests atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { requests.Add(1); w.WriteHeader(204) }))
	defer server.Close()
	for _, delta := range []int{0, -1} {
		sender, err := NewHTTP(HTTPConfig{URL: server.URL, AllowHTTP: true, MaxPayloadBytes: len(encoded) + delta, MaxWireBytes: len(encoded) + delta})
		if err != nil {
			t.Fatal(err)
		}
		err = sender.Write(context.Background(), b)
		if (err == nil) != (delta == 0) {
			t.Fatalf("boundary %d: %v", delta, err)
		}
	}
	if requests.Load() != 1 {
		t.Fatal("boundary sent too many requests")
	}
}

func BenchmarkOTLPThousandRecordPlanning(b *testing.B) {
	sender, err := NewHTTP(HTTPConfig{URL: "https://collector.example.test", Format: "otlp_protobuf", Gzip: true})
	if err != nil {
		b.Fatal(err)
	}
	input := batch("benchmark")
	input.Records = nil
	for i := 0; i < 1000; i++ {
		input.Records = append(input.Records, hm.Record{ID: fmt.Sprint(i), Attributes: map[string]any{"state": "running"}, Metrics: map[string]hm.Metric{"cpu_seconds": {Value: 42, Unit: "s", Type: "counter"}}})
	}
	raw, err := encodeBatch(input, defaultBatchBytes)
	if err != nil {
		b.Fatal(err)
	}
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		plan, err := sender.plan(context.Background(), input, raw)
		if err != nil {
			b.Fatal(err)
		}
		if len(plan.chunks) < 11 {
			b.Fatal("fixture was not split")
		}
	}
}

func TestNativeChunksPreserveItemsAndRejectOversizedItemBeforeSend(t *testing.T) {
	var received, requests int
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests++
		var b hm.Batch
		if err := json.NewDecoder(r.Body).Decode(&b); err != nil {
			t.Error(err)
		}
		if len(b.Records)+len(b.Changes) > 2 || r.Header.Get("X-Ceburu-Chunk-Count") == "" {
			t.Error("missing chunk limit/identity")
		}
		received += len(b.Records) + len(b.Changes)
		w.WriteHeader(204)
	}))
	defer server.Close()
	sender, err := NewHTTP(HTTPConfig{URL: server.URL, AllowHTTP: true, MaxItems: 2, MaxPayloadBytes: 1024, MaxWireBytes: 1024})
	if err != nil {
		t.Fatal(err)
	}
	b := batch("chunks")
	for i := 0; i < 4; i++ {
		b.Records = append(b.Records, hm.Record{ID: fmt.Sprint(i)})
	}
	if err = sender.Write(context.Background(), b); err != nil {
		t.Fatal(err)
	}
	if received != 5 || requests != 3 {
		t.Fatalf("received=%d requests=%d", received, requests)
	}
	requests = 0
	b.Records[len(b.Records)-1].Attributes = map[string]any{"huge": strings.Repeat("x", 2048)}
	if err = sender.Write(context.Background(), b); err == nil || requests != 0 {
		t.Fatalf("invalid batch partly sent: %d %v", requests, err)
	}
}
