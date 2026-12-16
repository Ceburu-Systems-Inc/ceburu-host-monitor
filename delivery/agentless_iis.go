package delivery

import (
	"fmt"
	"math"
	"strings"
	"time"

	common "go.opentelemetry.io/proto/otlp/common/v1"

	hm "github.com/Ceburu-Systems-Inc/ceburu-host-monitor"
)

// iisFacts is the IIS role of a host, carried on the resource of every batch of that host the way
// the C++ agent attached it to the asset.
type iisFacts struct {
	role                 bool
	status, sites, pools string
}

func iisResource(f iisFacts) []*common.KeyValue {
	if !f.role {
		return nil
	}
	attrs := []*common.KeyValue{{Key: "agentless.role.iis", Value: &common.AnyValue{Value: &common.AnyValue_BoolValue{BoolValue: true}}}}
	for _, p := range [][2]string{{"agentless.iis.service_status", f.status}, {"agentless.iis.site_count", f.sites}, {"agentless.iis.app_pool_count", f.pools}} {
		if p[1] != "" {
			attrs = append(attrs, textAttribute(p[0], p[1]))
		}
	}
	return attrs
}

// iisRate reads a per-second value that the cooked W3SVC counters report directly; when only the
// raw cumulative counter was collected (the script's fallback) it is derived from consecutive batches.
func (m *mapper) iisRate(r hm.Record, name, raw string) (float64, bool) {
	if v, ok := val(r, name); ok {
		return v, true
	}
	if raw != "" {
		return m.rates.get(r.ID, raw)
	}
	return 0, false
}

func iisTotal(r hm.Record, name, raw string) (float64, bool) {
	if v, ok := val(r, name); ok {
		return v, true
	}
	if raw != "" {
		return val(r, raw)
	}
	return 0, false
}

func (m *mapper) optGauge(name, unit string, v float64, ok bool, labels ...string) {
	if ok {
		m.gauge(name, unit, v, labels...)
	}
}

func started(state string) float64 {
	return statusGauge(state, "Started")
}

func parseTime(s string) (time.Time, bool) {
	t, err := time.Parse(time.RFC3339Nano, s)
	return t, err == nil
}

// iis maps the iis group to agentless.iis.*. The C++ collector summed worker-process counters per
// pool and read web-service totals from the _Total instance; the same sums are taken here from
// the worker_process and webservice_counters records.
func (m *mapper) iis() {
	var host, aspnet, cache, total *hm.Record
	var sites, pools, workers []hm.Record
	webByName := map[string]hm.Record{}
	for i, r := range m.recs {
		switch attrString(r, "kind") {
		case "site":
			sites = append(sites, r)
		case "application_pool":
			pools = append(pools, r)
		case "worker_process":
			workers = append(workers, r)
		case "webservice_counters":
			name := strings.ToLower(attrString(r, "name"))
			webByName[name] = r
			if name == "_total" {
				total = &m.recs[i]
			}
		case "aspnet_counters":
			aspnet = &m.recs[i]
		case "webservice_cache_counters":
			cache = &m.recs[i]
		case "":
			if r.ID == "iis" {
				host = &m.recs[i]
			}
		}
	}
	if host == nil {
		return
	}
	if attrString(*host, "installation_status") != "installed" {
		setFacts(m.b.Target.ID, func(f *hostFacts) { f.iis = iisFacts{} })
		return
	}
	hasAdmin := attrString(*host, "webadministration_available") == "true"
	facts := iisFacts{role: true, status: attrString(*host, "service_status")}
	if hasAdmin {
		facts.sites, facts.pools = fmt.Sprint(len(sites)), fmt.Sprint(len(pools))
	}
	setFacts(m.b.Target.ID, func(f *hostFacts) { f.iis = facts })

	m.gauge("agentless.iis.installed", "1", 1)
	if hasAdmin {
		m.gauge("agentless.iis.site_count", "1", float64(len(sites)))
		m.gauge("agentless.iis.app_pool_count", "1", float64(len(pools)))
	}
	m.gauge("agentless.iis.service_status", "1", statusGauge(facts.status, "Running"), "agentless.iis.service_status_text", facts.status)
	if was := attrString(*host, "was_service_status"); was != "" {
		m.gauge("agentless.iis.was_status", "1", statusGauge(was, "Running"), "agentless.iis.was_status_text", was)
	}

	m.webServer(*host, total, aspnet, cache, workers)
	m.iisSites(sites, webByName)
	m.iisPools(pools, workers, sites, webByName)
}

func (m *mapper) webServer(host hm.Record, total, aspnet, cache *hm.Record, workers []hm.Record) {
	const p = "agentless.iis.web_server."
	uptime, ok := val(host, "service_uptime_seconds")
	if !ok && total != nil {
		uptime, ok = val(*total, "service_uptime_seconds")
	}
	m.optGauge(p+"uptime", "s", uptime, ok)
	n, ok := val(host, "worker_process_count")
	m.optGauge(p+"instance_count", "1", n, ok)

	if total != nil {
		t := *total
		for _, g := range []struct{ metric, name string }{
			{"current_connections", "current_connections"}, {"maximum_connections", "maximum_connections"},
			{"total_connection_attempts", "total_connection_attempts"},
			{"anonymous_users_current", "anonymous_users_current"}, {"anonymous_users_total", "anonymous_users_total"},
			{"non_anonymous_users_current", "non_anonymous_users_current"}, {"non_anonymous_users_total", "non_anonymous_users_total"},
		} {
			v, ok := val(t, g.name)
			m.optGauge(p+g.metric, "1", v, ok)
		}
		v, ok := iisTotal(t, "total_requests", "TotalMethodRequestsPersec")
		m.optGauge(p+"total_requests", "1", v, ok)
		v, ok = m.iisRate(t, "requests_per_sec", "TotalMethodRequestsPersec")
		m.optGauge(p+"requests_per_sec", "1/s", v, ok)
		sent, okS := m.iisRate(t, "bytes_sent_per_sec", "BytesSentPersec")
		recv, okR := m.iisRate(t, "bytes_received_per_sec", "BytesReceivedPersec")
		m.optGauge(p+"bytes_transferred_per_sec", "By/s", sent+recv, okS || okR)
		sent, okS = iisTotal(t, "total_bytes_sent", "BytesSentPersec")
		recv, okR = iisTotal(t, "total_bytes_received", "BytesReceivedPersec")
		m.optGauge(p+"total_bytes_transferred", "By", sent+recv, okS || okR)
	}
	if aspnet != nil {
		for _, g := range []struct{ metric, name, unit string }{
			{"requests_queued", "requests_queued", "1"}, {"requests_executing", "requests_executing", "1"},
			{"request_wait_time", "request_wait_time_ms", "ms"}, {"restarts", "worker_process_restarts", "1"},
		} {
			v, ok := val(*aspnet, g.name)
			m.optGauge(p+g.metric, g.unit, v, ok)
		}
	}
	if cache != nil {
		for _, g := range []struct{ metric, name, unit string }{
			{"file_cache_current", "file_cache_bytes", "By"}, {"file_cache_total", "file_cache_max_bytes", "By"},
			{"file_cache_hits", "file_cache_hits", "1"}, {"file_cache_misses", "file_cache_misses", "1"},
			{"files_cached", "files_cached", "1"}, {"uris_cached", "uris_cached", "1"},
			{"url_cache_current", "uris_cached", "1"}, {"url_cache_total", "uris_cached_total", "1"},
			{"url_cache_hits", "uri_cache_hits", "1"}, {"url_cache_misses", "uri_cache_misses", "1"},
		} {
			v, ok := val(*cache, g.name)
			m.optGauge(p+g.metric, g.unit, v, ok)
		}
	}
	if m.b.Health.Partial {
		return // a sum over a truncated worker list would read as IIS getting lighter
	}
	var ws, priv, cpu float64
	for _, w := range workers {
		v, _ := val(w, "working_set")
		ws += v
		v, _ = val(w, "private_bytes")
		priv += v
		v, _ = val(w, "cpu_percent")
		cpu += v
	}
	m.gauge(p+"memory_usage", "By", ws)
	m.gauge(p+"private_bytes", "By", priv)
	m.gauge(p+"cpu_usage", "%", cpu)
	if m.facts.cores > 0 {
		m.gauge(p+"cpu_utilization", "1", cpu/(100*m.facts.cores))
	}
}

func siteLabels(r hm.Record) []string {
	return []string{"agentless.iis.site.name", attrString(r, "name"), "agentless.iis.site.id", attrString(r, "site_id"),
		"agentless.iis.site.physical_path", attrString(r, "physical_path"), "agentless.iis.site.app_pool", attrString(r, "application_pool")}
}

var siteRates = []struct{ metric, name, raw, unit string }{
	{"bytes_sent_per_sec", "bytes_sent_per_sec", "BytesSentPersec", "By/s"}, {"bytes_received_per_sec", "bytes_received_per_sec", "BytesReceivedPersec", "By/s"},
	{"get_requests_per_sec", "get_requests_per_sec", "GetRequestsPersec", "1/s"}, {"post_requests_per_sec", "post_requests_per_sec", "PostRequestsPersec", "1/s"},
	{"put_requests_per_sec", "put_requests_per_sec", "", "1/s"}, {"delete_requests_per_sec", "delete_requests_per_sec", "", "1/s"},
}

func (m *mapper) iisSites(sites []hm.Record, web map[string]hm.Record) {
	const p = "agentless.iis.site."
	for _, s := range sites {
		labels := siteLabels(s)
		m.gauge(p+"state", "1", started(attrString(s, "state")), labels...)
		for _, b := range attrMaps(s, "bindings") {
			thumbprint := mapText(b, "thumbprint")
			if thumbprint == "" {
				continue
			}
			signed := ""
			if v, ok := b["self_signed"].(bool); ok {
				signed = fmt.Sprint(v)
			}
			cert := append(append([]string(nil), labels...), p+"certificate.thumbprint", thumbprint, p+"certificate.binding", mapText(b, "binding"),
				p+"certificate.store", mapText(b, "store_name"), p+"certificate.subject", mapText(b, "subject"), p+"certificate.issuer", mapText(b, "issuer"),
				p+"certificate.starts_at_iso", mapText(b, "not_before"), p+"certificate.expires_at_iso", mapText(b, "not_after"), p+"certificate.self_signed", signed)
			resolved, _ := b["resolved"].(bool)
			resolvedValue := 0.0
			if resolved {
				resolvedValue = 1
			}
			m.gauge(p+"certificate.resolved", "1", resolvedValue, cert...)
			if expires, ok := parseTime(mapText(b, "not_after")); resolved && ok {
				// Negative once expired; the magnitude says how long the expired certificate has been served.
				m.gauge(p+"certificate.days_to_expiry", "d", math.Round(expires.Sub(m.b.ObservedAt).Hours()/24*1000)/1000, cert...)
				m.gauge(p+"certificate.expires_at", "s", float64(expires.Unix()), cert...)
			}
		}
		w, ok := web[strings.ToLower(attrString(s, "name"))]
		if !ok {
			continue
		}
		for _, g := range []struct{ metric, name, unit string }{
			{"current_connections", "current_connections", "1"}, {"maximum_connections", "maximum_connections", "1"},
			{"total_connection_attempts", "total_connection_attempts", "1"}, {"uptime", "service_uptime_seconds", "s"},
			{"total_get_requests", "total_get_requests", "1"}, {"total_post_requests", "total_post_requests", "1"},
			{"total_put_requests", "total_put_requests", "1"}, {"total_delete_requests", "total_delete_requests", "1"},
		} {
			v, ok := val(w, g.name)
			m.optGauge(p+g.metric, g.unit, v, ok, labels...)
		}
		for _, g := range siteRates {
			v, ok := m.iisRate(w, g.name, g.raw)
			m.optGauge(p+g.metric, g.unit, v, ok, labels...)
		}
	}
}

func (m *mapper) iisPools(pools, workers, sites []hm.Record, web map[string]hm.Record) {
	const p = "agentless.iis.app_pool."
	for _, pool := range pools {
		name := attrString(pool, "name")
		var mine []hm.Record
		for _, w := range workers {
			if strings.EqualFold(attrString(w, "app_pool"), name) {
				mine = append(mine, w)
			}
		}
		labels := []string{p + "name", name,
			p + "clr_version", firstNonEmpty(attrString(pool, "runtime_version"), "No Managed Code"),
			p + "pipeline_mode", firstNonEmpty(attrString(pool, "pipeline_mode"), "Unknown")}
		if len(mine) > 0 {
			labels = append(labels, p+"worker_process", "w3wp.exe")
		}
		lastRecycle := attrString(pool, "last_recycle_at")
		labels = append(labels, p+"last_recycle_at", lastRecycle)

		sum := func(key string) (total float64, found bool) {
			for _, w := range mine {
				if v, ok := val(w, key); ok {
					total, found = total+v, true
				}
			}
			return
		}
		var uptime float64
		var oldest time.Time
		for _, w := range mine {
			if t, ok := parseTime(attrString(w, "start_time")); ok && (oldest.IsZero() || t.Before(oldest)) {
				oldest = t
			}
		}
		if !oldest.IsZero() {
			uptime = math.Max(0, m.b.ObservedAt.Sub(oldest).Seconds())
		}
		workerCount := float64(len(mine))
		if v, ok := val(pool, "worker_process_count"); ok {
			workerCount = v
		}
		ws, _ := sum("working_set")
		priv, _ := sum("private_bytes")
		m.gauge(p+"state", "1", started(attrString(pool, "state")), labels...)
		m.gauge(p+"uptime", "s", uptime, labels...)
		m.gauge(p+"worker_process_count", "1", workerCount, labels...)
		m.gauge(p+"memory_usage", "By", ws, labels...)
		m.gauge(p+"working_set", "By", ws, labels...)
		m.gauge(p+"private_bytes", "By", priv, labels...)

		if _, perf := sum("cpu_percent"); perf {
			for _, g := range []struct{ metric, name, unit string }{
				{"handle_count", "handle_count", "1"}, {"thread_count", "thread_count", "1"}, {"cpu_usage", "cpu_percent", "%"},
				{"virtual_bytes", "virtual_bytes", "By"}, {"io_read_ops_per_sec", "io_read_operations_per_sec", "1/s"}, {"io_write_ops_per_sec", "io_write_operations_per_sec", "1/s"},
			} {
				v, ok := sum(g.name)
				m.optGauge(p+g.metric, g.unit, v, ok, labels...)
			}
		}
		v, ok := val(pool, "queue_length")
		m.optGauge(p+"queue_length", "1", v, ok, labels...)

		// Per pool, the sum of its sites' method rates: the per-worker W3SVC_W3WP counter is not collected.
		var rps float64
		for _, s := range sites {
			if w, ok := web[strings.ToLower(attrString(s, "name"))]; ok && strings.EqualFold(attrString(s, "application_pool"), name) {
				for _, g := range siteRates[2:] {
					r, _ := m.iisRate(w, g.name, g.raw)
					rps += r
				}
			}
		}
		m.gauge(p+"requests_per_sec", "1/s", rps, labels...)

		v, ok = val(pool, "recycle_count")
		m.optGauge(p+"recycle_count", "1", v, ok, labels...)
		if t, ok := parseTime(lastRecycle); ok {
			m.gauge(p+"last_recycle_time", "s", float64(t.Unix()), labels...)
		}
		v, ok = val(pool, "recent_recycles")
		m.optGauge(p+"recent_recycles", "1", v, ok, labels...)

		if _, clr := sum("clr_gen0_heap_bytes"); clr {
			for _, g := range []struct{ metric, name, unit string }{
				{"total_exceptions_thrown", "clr_exceptions_thrown", "1"}, {"exceptions_thrown_per_sec", "clr_exceptions_per_sec", "1/s"},
				{"throw_to_catch_depth_per_sec", "clr_throw_to_catch_depth_per_sec", "1/s"}, {"contention_rate_per_sec", "clr_contention_rate_per_sec", "1/s"},
				{"gen0_collections", "clr_gen0_collections", "1"}, {"gen1_collections", "clr_gen1_collections", "1"}, {"gen2_collections", "clr_gen2_collections", "1"},
				{"gen0_heap_size", "clr_gen0_heap_bytes", "By"}, {"gen1_heap_size", "clr_gen1_heap_bytes", "By"}, {"gen2_heap_size", "clr_gen2_heap_bytes", "By"},
				{"loh_size", "clr_large_object_heap_bytes", "By"},
			} {
				v, ok := sum(g.name)
				m.optGauge("agentless.iis.clr."+g.metric, g.unit, v, ok, labels...)
			}
		}
	}
}
