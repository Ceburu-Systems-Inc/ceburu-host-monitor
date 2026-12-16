package delivery

import (
	"math"
	"testing"
	"time"

	hm "github.com/Ceburu-Systems-Inc/ceburu-host-monitor"
)

func iisRecords(at time.Time) []hm.Record {
	cert := map[string]any{"protocol": "https", "binding": "*:443:", "resolved": true, "thumbprint": "AB12", "store_name": "WebHosting", "subject": "CN=a", "issuer": "CN=ca",
		"not_before": "2026-01-01T00:00:00.0000000Z", "not_after": at.Add(48 * time.Hour).UTC().Format("2006-01-02T15:04:05.0000000Z"), "self_signed": false}
	missing := map[string]any{"protocol": "https", "binding": "*:8443:", "resolved": false, "thumbprint": "DEAD", "store_name": "My"}
	return []hm.Record{
		{ID: "iis", Attributes: map[string]any{"installation_status": "installed", "webadministration_available": true, "service_status": "Running", "was_service_status": "Stopped"},
			Metrics: map[string]hm.Metric{"worker_process_count": gauge(2, "1"), "service_uptime_seconds": gauge(900, "s")}},
		{ID: "site:1", Attributes: map[string]any{"kind": "site", "name": "Default Web Site", "site_id": float64(1), "state": "Started", "application_pool": "DefaultAppPool",
			"physical_path": "C:\\inetpub", "bindings": []any{cert, missing, map[string]any{"protocol": "http", "binding": "*:80:"}}}},
		{ID: "site:2", Attributes: map[string]any{"kind": "site", "name": "Api", "site_id": float64(2), "state": "Stopped", "application_pool": "DefaultAppPool"}},
		{ID: "pool:DefaultAppPool", Attributes: map[string]any{"kind": "application_pool", "name": "DefaultAppPool", "state": "Started", "runtime_version": "v4.0", "pipeline_mode": "Integrated",
			"last_recycle_at": "2026-01-02T00:00:00.0000000Z"}, Metrics: map[string]hm.Metric{"queue_length": gauge(3, "{request}"), "recycle_count": counter(7, "{recycle}"),
			"worker_process_count": gauge(2, "1"), "recent_recycles": gauge(4, "{recycle}")}},
		{ID: "pool:Idle", Attributes: map[string]any{"kind": "application_pool", "name": "Idle", "state": "Stopped"}},
		{ID: "worker:10", Attributes: map[string]any{"kind": "worker_process", "pid": float64(10), "app_pool": "DefaultAppPool", "start_time": at.Add(-time.Hour).UTC().Format(time.RFC3339Nano)},
			Metrics: map[string]hm.Metric{"private_bytes": gauge(100, "By"), "working_set": gauge(200, "By"), "cpu_percent": gauge(10, "%"), "handle_count": gauge(5, "1"), "thread_count": gauge(6, "1"),
				"virtual_bytes": gauge(1000, "By"), "io_read_operations_per_sec": gauge(1, "{operation}/s"), "io_write_operations_per_sec": gauge(2, "{operation}/s"),
				"clr_gen0_collections": counter(3, "{collection}"), "clr_gen0_heap_bytes": gauge(30, "By"), "clr_exceptions_thrown": counter(4, "{exception}"), "clr_exceptions_per_sec": gauge(0.5, "{exception}/s")}},
		{ID: "worker:11", Attributes: map[string]any{"kind": "worker_process", "pid": float64(11), "app_pool": "DefaultAppPool", "start_time": at.Add(-10 * time.Minute).UTC().Format(time.RFC3339Nano)},
			Metrics: map[string]hm.Metric{"private_bytes": gauge(50, "By"), "working_set": gauge(60, "By"), "cpu_percent": gauge(5, "%"), "handle_count": gauge(1, "1"), "thread_count": gauge(1, "1"),
				"virtual_bytes": gauge(10, "By"), "clr_gen0_collections": counter(1, "{collection}"), "clr_gen0_heap_bytes": gauge(10, "By")}},
		{ID: "webservice:_Total", Attributes: map[string]any{"kind": "webservice_counters", "name": "_Total"}, Metrics: map[string]hm.Metric{
			"current_connections": gauge(9, "1"), "maximum_connections": gauge(20, "1"), "total_connection_attempts": counter(100, "1"), "anonymous_users_current": gauge(1, "1"),
			"non_anonymous_users_current": gauge(2, "1"), "anonymous_users_total": counter(11, "1"), "non_anonymous_users_total": counter(12, "1"),
			"total_requests": counter(500, "{request}"), "requests_per_sec": gauge(7, "{request}/s"), "bytes_sent_per_sec": gauge(100, "By/s"), "bytes_received_per_sec": gauge(50, "By/s"),
			"total_bytes_sent": counter(1000, "By"), "total_bytes_received": counter(400, "By")}},
		{ID: "webservice:Default Web Site", Attributes: map[string]any{"kind": "webservice_counters", "name": "Default Web Site"}, Metrics: map[string]hm.Metric{
			"current_connections": gauge(4, "1"), "maximum_connections": gauge(8, "1"), "total_connection_attempts": counter(40, "1"), "service_uptime_seconds": gauge(800, "s"),
			"bytes_sent_per_sec": gauge(60, "By/s"), "bytes_received_per_sec": gauge(30, "By/s"), "get_requests_per_sec": gauge(3, "{request}/s"), "post_requests_per_sec": gauge(2, "{request}/s"),
			"put_requests_per_sec": gauge(1, "{request}/s"), "delete_requests_per_sec": gauge(0.5, "{request}/s"),
			"total_get_requests": counter(300, "{request}"), "total_post_requests": counter(200, "{request}"), "total_put_requests": counter(10, "{request}"), "total_delete_requests": counter(5, "{request}")}},
		{ID: "aspnet", Attributes: map[string]any{"kind": "aspnet_counters"}, Metrics: map[string]hm.Metric{"requests_queued": gauge(1, "{request}"), "requests_executing": gauge(2, "{request}"),
			"request_wait_time_ms": gauge(15, "ms"), "worker_process_restarts": counter(3, "{restart}")}},
		{ID: "webservice_cache", Attributes: map[string]any{"kind": "webservice_cache_counters"}, Metrics: map[string]hm.Metric{"file_cache_bytes": gauge(1, "By"), "file_cache_max_bytes": gauge(2, "By"),
			"file_cache_hits": counter(3, "1"), "file_cache_misses": counter(4, "1"), "files_cached": gauge(5, "{file}"), "uris_cached": gauge(6, "{uri}"), "uris_cached_total": counter(7, "{uri}"),
			"uri_cache_hits": counter(8, "1"), "uri_cache_misses": counter(9, "1")}},
	}
}

func near(t *testing.T, got, want float64, what string) {
	t.Helper()
	if math.Abs(got-want) > 1e-6 {
		t.Fatalf("%s = %v, want %v", what, got, want)
	}
}

func TestLegacyIISMetricsAndResource(t *testing.T) {
	at := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	sys := legacyBatch("sys", hm.System, "iis-host", at, hm.Record{ID: "host", Attributes: map[string]any{"hostname": "WEB1"}, Metrics: map[string]hm.Metric{"cpu_logical_processors": gauge(4, "1")}})
	legacyPoints(t, sys)
	b := legacyBatch("i1", hm.IIS, "iis-host", at, iisRecords(at)...)
	points, res := legacyPoints(t, b)

	if res["agentless.iis.service_status"] != "Running" || res["agentless.iis.site_count"] != "2" || res["agentless.iis.app_pool_count"] != "2" || res["host.name"] != "WEB1" {
		t.Fatalf("resource: %v", res)
	}
	o, _ := newOTLPBatch(b)
	var role bool
	for _, kv := range o.res.Attributes {
		if kv.Key == "agentless.role.iis" {
			role = kv.Value.GetBoolValue()
		}
	}
	if !role {
		t.Fatal("agentless.role.iis missing or not a bool")
	}
	if _, other := legacyPoints(t, legacyBatch("sys2", hm.Storage, "iis-host", at.Add(time.Minute))); other["agentless.role.iis"] != "" {
		t.Fatalf("other batch is a string attribute: %v", other)
	}

	web := func(name string, want float64) {
		t.Helper()
		near(t, one(t, points, "agentless.iis.web_server."+name, nil), want, name)
	}
	near(t, one(t, points, "agentless.iis.installed", nil), 1, "installed")
	near(t, one(t, points, "agentless.iis.site_count", nil), 2, "site_count")
	near(t, one(t, points, "agentless.iis.service_status", map[string]string{"agentless.iis.service_status_text": "Running"}), 1, "service_status")
	near(t, one(t, points, "agentless.iis.was_status", map[string]string{"agentless.iis.was_status_text": "Stopped"}), 0, "was_status")
	for name, want := range map[string]float64{"uptime": 900, "instance_count": 2, "current_connections": 9, "maximum_connections": 20, "total_connection_attempts": 100,
		"anonymous_users_current": 1, "anonymous_users_total": 11, "non_anonymous_users_current": 2, "non_anonymous_users_total": 12, "total_requests": 500, "requests_per_sec": 7,
		"bytes_transferred_per_sec": 150, "total_bytes_transferred": 1400, "requests_queued": 1, "requests_executing": 2, "request_wait_time": 15, "restarts": 3,
		"file_cache_current": 1, "file_cache_total": 2, "file_cache_hits": 3, "file_cache_misses": 4, "files_cached": 5, "uris_cached": 6, "url_cache_current": 6,
		"url_cache_total": 7, "url_cache_hits": 8, "url_cache_misses": 9, "memory_usage": 260, "private_bytes": 150, "cpu_usage": 15, "cpu_utilization": 15.0 / 400} {
		web(name, want)
	}

	site := map[string]string{"agentless.iis.site.name": "Default Web Site", "agentless.iis.site.id": "1", "agentless.iis.site.physical_path": "C:\\inetpub", "agentless.iis.site.app_pool": "DefaultAppPool"}
	near(t, one(t, points, "agentless.iis.site.state", site), 1, "site state")
	near(t, one(t, points, "agentless.iis.site.state", map[string]string{"agentless.iis.site.name": "Api"}), 0, "stopped site")
	for name, want := range map[string]float64{"current_connections": 4, "maximum_connections": 8, "total_connection_attempts": 40, "uptime": 800, "bytes_sent_per_sec": 60, "bytes_received_per_sec": 30,
		"get_requests_per_sec": 3, "post_requests_per_sec": 2, "put_requests_per_sec": 1, "delete_requests_per_sec": 0.5, "total_get_requests": 300, "total_post_requests": 200,
		"total_put_requests": 10, "total_delete_requests": 5} {
		near(t, one(t, points, "agentless.iis.site."+name, site), want, "site "+name)
	}
	if len(points["agentless.iis.site.current_connections"]) != 1 {
		t.Fatal("a site without counters must not get counter series")
	}
	certLabels := map[string]string{"agentless.iis.site.name": "Default Web Site", "agentless.iis.site.certificate.thumbprint": "AB12", "agentless.iis.site.certificate.binding": "*:443:",
		"agentless.iis.site.certificate.store": "WebHosting", "agentless.iis.site.certificate.subject": "CN=a", "agentless.iis.site.certificate.issuer": "CN=ca",
		"agentless.iis.site.certificate.starts_at_iso": "2026-01-01T00:00:00.0000000Z", "agentless.iis.site.certificate.self_signed": "false"}
	near(t, one(t, points, "agentless.iis.site.certificate.days_to_expiry", certLabels), 2, "days_to_expiry")
	near(t, one(t, points, "agentless.iis.site.certificate.expires_at", certLabels), float64(at.Add(48*time.Hour).Unix()), "expires_at")
	near(t, one(t, points, "agentless.iis.site.certificate.resolved", certLabels), 1, "resolved")
	near(t, one(t, points, "agentless.iis.site.certificate.resolved", map[string]string{"agentless.iis.site.certificate.thumbprint": "DEAD"}), 0, "unresolved")
	if len(points["agentless.iis.site.certificate.days_to_expiry"]) != 1 || len(points["agentless.iis.site.certificate.resolved"]) != 2 {
		t.Fatalf("unresolved bindings must only report resolved=0: %v", points["agentless.iis.site.certificate.days_to_expiry"])
	}
	if p := points["agentless.iis.site.certificate.days_to_expiry"][0]; p.labels["agentless.iis.site.certificate.expires_at_iso"] == "" {
		t.Fatal("expires_at_iso label missing")
	}

	pool := map[string]string{"agentless.iis.app_pool.name": "DefaultAppPool", "agentless.iis.app_pool.clr_version": "v4.0", "agentless.iis.app_pool.pipeline_mode": "Integrated",
		"agentless.iis.app_pool.worker_process": "w3wp.exe", "agentless.iis.app_pool.last_recycle_at": "2026-01-02T00:00:00.0000000Z"}
	for name, want := range map[string]float64{"state": 1, "uptime": 3600, "worker_process_count": 2, "memory_usage": 260, "working_set": 260, "private_bytes": 150, "handle_count": 6,
		"thread_count": 7, "cpu_usage": 15, "virtual_bytes": 1010, "io_read_ops_per_sec": 1, "io_write_ops_per_sec": 2, "queue_length": 3, "requests_per_sec": 6.5, "recycle_count": 7,
		"recent_recycles": 4, "last_recycle_time": float64(time.Date(2026, 1, 2, 0, 0, 0, 0, time.UTC).Unix())} {
		near(t, one(t, points, "agentless.iis.app_pool."+name, pool), want, "pool "+name)
	}
	for name, want := range map[string]float64{"total_exceptions_thrown": 4, "exceptions_thrown_per_sec": 0.5, "gen0_collections": 4, "gen0_heap_size": 40} {
		near(t, one(t, points, "agentless.iis.clr."+name, pool), want, "clr "+name)
	}
	idle := map[string]string{"agentless.iis.app_pool.name": "Idle", "agentless.iis.app_pool.clr_version": "No Managed Code", "agentless.iis.app_pool.pipeline_mode": "Unknown"}
	near(t, one(t, points, "agentless.iis.app_pool.state", idle), 0, "idle state")
	near(t, one(t, points, "agentless.iis.app_pool.requests_per_sec", idle), 0, "idle rps")
	near(t, one(t, points, "agentless.iis.app_pool.uptime", idle), 0, "idle uptime")
	if len(points["agentless.iis.app_pool.cpu_usage"]) != 1 || len(points["agentless.iis.app_pool.recycle_count"]) != 1 {
		t.Fatal("a pool without workers or counters must not get those series")
	}
	for name := range points {
		if len(name) > 12 && name[:12] == "ceburu.host." {
			t.Fatalf("generic name leaked: %s", name)
		}
	}
}

func TestLegacyIISNotInstalledEmitsNothingAndClearsRole(t *testing.T) {
	at := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	legacyPoints(t, legacyBatch("a", hm.IIS, "iis-gone", at, iisRecords(at)...))
	gone := hm.Record{ID: "iis", Attributes: map[string]any{"installation_status": "not_installed"}, Metrics: map[string]hm.Metric{"worker_process_count": gauge(0, "1")}}
	points, res := legacyPoints(t, legacyBatch("b", hm.IIS, "iis-gone", at.Add(time.Minute), gone))
	if len(points) != 1 || res["agentless.iis.service_status"] != "" {
		t.Fatalf("points %v resource %v", points, res)
	}
}

func TestLegacyIISWithoutWebAdministrationOmitsCounts(t *testing.T) {
	at := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	host := hm.Record{ID: "iis", Attributes: map[string]any{"installation_status": "installed", "webadministration_available": false, "service_status": "Running"}}
	points, res := legacyPoints(t, legacyBatch("a", hm.IIS, "iis-noadmin", at, host))
	if res["agentless.iis.service_status"] != "Running" || res["agentless.iis.site_count"] != "" || len(points["agentless.iis.site_count"]) != 0 {
		t.Fatalf("points %v resource %v", points, res)
	}
}

func TestLegacyIISRawCountersFallBackToDerivedRates(t *testing.T) {
	at := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	host := hm.Record{ID: "iis", Attributes: map[string]any{"installation_status": "installed", "webadministration_available": true}}
	site := hm.Record{ID: "site:1", Attributes: map[string]any{"kind": "site", "name": "S", "site_id": float64(1), "state": "Started", "application_pool": "P"}}
	pool := hm.Record{ID: "pool:P", Attributes: map[string]any{"kind": "application_pool", "name": "P", "state": "Started"}}
	raw := func(requests, sent, recv float64) []hm.Record {
		return []hm.Record{host, site, pool,
			{ID: "webservice:_Total", Attributes: map[string]any{"kind": "webservice_counters", "name": "_Total"}, Metrics: map[string]hm.Metric{"TotalMethodRequestsPersec": counter(requests, "{request}"),
				"BytesSentPersec": counter(sent, "By"), "BytesReceivedPersec": counter(recv, "By")}},
			{ID: "webservice:S", Attributes: map[string]any{"kind": "webservice_counters", "name": "S"}, Metrics: map[string]hm.Metric{"GetRequestsPersec": counter(requests, "{request}"),
				"BytesSentPersec": counter(sent, "By")}}}
	}
	legacyPoints(t, legacyBatch("r1", hm.IIS, "iis-raw", at, raw(100, 1000, 500)...))
	points, _ := legacyPoints(t, legacyBatch("r2", hm.IIS, "iis-raw", at.Add(10*time.Second), raw(150, 3000, 700)...))
	near(t, one(t, points, "agentless.iis.web_server.requests_per_sec", nil), 5, "requests_per_sec")
	near(t, one(t, points, "agentless.iis.web_server.bytes_transferred_per_sec", nil), 220, "bytes_transferred_per_sec")
	near(t, one(t, points, "agentless.iis.web_server.total_requests", nil), 150, "total_requests")
	near(t, one(t, points, "agentless.iis.site.get_requests_per_sec", map[string]string{"agentless.iis.site.name": "S"}), 5, "site get rate")
	near(t, one(t, points, "agentless.iis.site.bytes_sent_per_sec", nil), 200, "site bytes sent")
	near(t, one(t, points, "agentless.iis.app_pool.requests_per_sec", map[string]string{"agentless.iis.app_pool.name": "P"}), 5, "pool rps")
}

func TestLegacyIISFailedBatchEmitsNothing(t *testing.T) {
	at := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	b := legacyBatch("f", hm.IIS, "iis-failed", at)
	b.Health = hm.Health{Status: "failed", Code: "permission_denied"}
	points, res := legacyPoints(t, b)
	if len(points) != 0 || res["agentless.monitoring.status"] != "monitoring" {
		t.Fatalf("points %v resource %v", points, res)
	}
}
