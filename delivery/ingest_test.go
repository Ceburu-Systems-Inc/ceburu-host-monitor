package delivery

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"

	hm "github.com/Ceburu-Systems-Inc/ceburu-host-monitor"
	metricscollector "go.opentelemetry.io/proto/otlp/collector/metrics/v1"
	"google.golang.org/protobuf/proto"
)

type posted struct {
	path, auth string
	body       []byte
}

func ingestServer(t *testing.T) (*httptest.Server, func() []posted) {
	var mu sync.Mutex
	var got []posted
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		mu.Lock()
		got = append(got, posted{r.URL.Path, r.Header.Get("Authorization"), body})
		mu.Unlock()
		w.Header().Set("Content-Type", "application/x-protobuf")
	}))
	t.Cleanup(server.Close)
	return server, func() []posted { mu.Lock(); defer mu.Unlock(); return append([]posted(nil), got...) }
}

func TestMetricsOnlySendsOnlyMetricsWithConfigID(t *testing.T) {
	server, requests := ingestServer(t)
	h, err := NewHTTP(HTTPConfig{URL: server.URL + "/asset", AllowHTTP: true, Format: "otlp_protobuf", MetricsOnly: true, ConfigID: "14",
		Token: func(context.Context) (string, error) { return "key-1", nil }})
	if err != nil {
		t.Fatal(err)
	}
	b := legacyBatch("g1", hm.System, "cfg-host", time.Date(2026, 1, 2, 3, 0, 0, 0, time.UTC), hm.Record{ID: "host", Attributes: map[string]any{"hostname": "WIN1"}, Metrics: map[string]hm.Metric{"cpu_percent": gauge(10, "%")}})
	raw := []byte(`{}`)
	if err = h.export(context.Background(), b, raw); err != nil {
		t.Fatal(err)
	}
	got := requests()
	if len(got) != 1 || got[0].path != "/asset/v1/metrics" || got[0].auth != "Bearer key-1" {
		t.Fatalf("requests %+v", got)
	}
	var request metricscollector.ExportMetricsServiceRequest
	if err = proto.Unmarshal(got[0].body, &request); err != nil || len(request.ResourceMetrics) != 1 {
		t.Fatalf("%v %+v", err, request.ResourceMetrics)
	}
	attrs := map[string]string{}
	for _, kv := range request.ResourceMetrics[0].Resource.Attributes {
		attrs[kv.Key] = kv.Value.GetStringValue()
	}
	if attrs["config_id"] != "14" {
		t.Fatalf("resource %v", attrs)
	}
}

func TestWithoutMetricsOnlyLogsStillGoToTheirPath(t *testing.T) {
	server, requests := ingestServer(t)
	h, err := NewHTTP(HTTPConfig{URL: server.URL, AllowHTTP: true, Format: "otlp_protobuf"})
	if err != nil {
		t.Fatal(err)
	}
	b := legacyBatch("g2", hm.System, "plain-host", time.Date(2026, 1, 2, 3, 0, 0, 0, time.UTC), hm.Record{ID: "host", Metrics: map[string]hm.Metric{"cpu_percent": gauge(10, "%")}})
	if err = h.export(context.Background(), b, []byte(`{}`)); err != nil {
		t.Fatal(err)
	}
	paths := map[string]bool{}
	for _, r := range requests() {
		paths[r.path] = true
	}
	if !paths["/v1/logs"] || !paths["/v1/metrics"] {
		t.Fatalf("paths %v", paths)
	}
}

func TestHeartbeatCarriesWhatTheBackendMatches(t *testing.T) {
	server, requests := ingestServer(t)
	h, err := NewHTTP(HTTPConfig{URL: server.URL + "/asset", AllowHTTP: true, Format: "otlp_protobuf", MetricsOnly: true, ConfigID: "14", CollectorID: "agent-uuid"})
	if err != nil {
		t.Fatal(err)
	}
	if err = h.heartbeat(context.Background()); err != nil {
		t.Fatal(err)
	}
	got := requests()
	if len(got) != 1 || got[0].path != "/asset/v1/metrics" {
		t.Fatalf("requests %+v", got)
	}
	var request metricscollector.ExportMetricsServiceRequest
	if err = proto.Unmarshal(got[0].body, &request); err != nil {
		t.Fatal(err)
	}
	rm := request.ResourceMetrics[0]
	attrs := map[string]string{}
	for _, kv := range rm.Resource.Attributes {
		attrs[kv.Key] = kv.Value.GetStringValue()
	}
	want := map[string]string{"agent.id": "agent-uuid", "config_id": "14", "agentless.signal": "agent.heartbeat", "agentless.health.status": "okay", "service.version": hm.Version}
	for key, value := range want {
		if attrs[key] != value {
			t.Fatalf("%s=%q in %v", key, attrs[key], attrs)
		}
	}
	metric := rm.ScopeMetrics[0].Metrics[0]
	if rm.ScopeMetrics[0].Scope.Name != "ceburu.agentless.heartbeat" || metric.Name != "agentless.probe.alive" || metric.GetGauge().DataPoints[0].GetAsDouble() != 1 {
		t.Fatalf("%+v", rm.ScopeMetrics[0])
	}
}

func TestOutputConfigIDNeedsOTLP(t *testing.T) {
	if _, err := hm.NormalizeOutputConfig(hm.OutputConfig{ConfigID: "14"}); err == nil {
		t.Fatal("config_id accepted with the json format")
	}
	if _, err := hm.NormalizeOutputConfig(hm.OutputConfig{Format: "otlp_protobuf", MetricsOnly: true, ConfigID: "14"}); err != nil {
		t.Fatal(err)
	}
}

func TestOutputTokenInConfigIsSentAsBearer(t *testing.T) {
	server, requests := ingestServer(t)
	cfg := hm.DefaultConfig()
	cfg.CollectorID = "agent-uuid"
	cfg.Output = hm.OutputConfig{Endpoint: server.URL + "/asset", AllowHTTP: true, Format: "otlp_protobuf", MetricsOnly: true, ConfigID: "14", Token: "key-from-config", Gzip: true}
	var err error
	if cfg.Output, err = hm.NormalizeOutputConfig(cfg.Output); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	out, err := Open(ctx, cfg, "", t.TempDir(), nil)
	if err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(5 * time.Second)
	for len(requests()) == 0 && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	cancel()
	out.Close()
	got := requests()
	if len(got) == 0 || got[0].auth != "Bearer key-from-config" {
		t.Fatalf("requests %+v", got)
	}
}

func TestOutputTokenAndTokenEnvAreExclusive(t *testing.T) {
	if _, err := hm.NormalizeOutputConfig(hm.OutputConfig{Token: "a", TokenEnv: "B"}); err == nil {
		t.Fatal("both accepted")
	}
	if _, err := hm.NormalizeOutputConfig(hm.OutputConfig{Token: "has space"}); err == nil {
		t.Fatal("space accepted")
	}
}

func TestOTLPAcceptedStatusIsSuccess(t *testing.T) {
	for _, status := range []int{http.StatusAccepted, http.StatusNoContent} {
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			io.Copy(io.Discard, r.Body)
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(status)
			if status == http.StatusAccepted {
				_, _ = w.Write([]byte(`{"status":"accepted"}`))
			}
		}))
		h, err := NewHTTP(HTTPConfig{URL: server.URL + "/asset", AllowHTTP: true, Format: "otlp_protobuf", MetricsOnly: true})
		if err != nil {
			t.Fatal(err)
		}
		if err = h.heartbeat(context.Background()); err != nil {
			t.Fatalf("status %d: %v", status, err)
		}
		server.Close()
	}
}
