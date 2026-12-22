package delivery

import (
	"cmp"
	"encoding/json"
	"fmt"
	"math"
	"net"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	common "go.opentelemetry.io/proto/otlp/common/v1"
	metrics "go.opentelemetry.io/proto/otlp/metrics/v1"

	hm "github.com/Ceburu-Systems-Inc/ceburu-host-monitor"
	"github.com/Ceburu-Systems-Inc/ceburu-host-monitor/asset"
)

// Translation of host batches into the metric names, labels and resource attributes the asset
// backend and its consumer already read (the vocabulary of the C++ agent's OtelMetricsMapper).
// Rates and host facts come from earlier batches, so the state is process-wide: newOTLPBatch is
// a free function reached from several export paths.

type rateSample struct {
	batch  string
	at     time.Time
	values map[string]float64
	rates  rateSet
}

type rateSet map[string]float64

func (r rateSet) get(id, name string) (float64, bool) {
	v, ok := r[id+"\x00"+name]
	return v, ok
}

// hostFacts are the system-group (or vCenter) readings other groups' batches need: process and
// service percentages divide by cores and total memory, and every batch's resource carries the host
// identity. vmon is the last complete vMon reading of the vCenter appliance the agent runs on, which
// its services group counts in the totals.
type hostFacts struct {
	res      map[string]string
	cores    float64
	memTotal float64
	mac      string
	iis      iisFacts
	failure  string
	vcenter  bool
	vmon     []vmonService
}

var legacyState = struct {
	sync.Mutex
	samples map[string]*rateSample
	facts   map[string]hostFacts
}{samples: map[string]*rateSample{}, facts: map[string]hostFacts{}}

// factsKey is the target whose resource a batch reports under: its own, or on a vCenter appliance
// the vCenter target's.
func factsKey(b hm.Batch) string { return cmp.Or(b.Target.Resource, b.Target.ID) }

func getFacts(target string) hostFacts {
	legacyState.Lock()
	defer legacyState.Unlock()
	return legacyState.facts[target]
}

func setFacts(target string, update func(*hostFacts)) {
	legacyState.Lock()
	defer legacyState.Unlock()
	f := legacyState.facts[target]
	update(&f)
	legacyState.facts[target] = f
}

// takeRates derives per-second rates of every counter from the previous batch of the same target
// and group. A batch seen before (validation, then export) gets its first answer again, and a
// batch not newer than the stored one (a spool replay) gets none, so replays cannot skew the baseline.
func takeRates(b hm.Batch, recs []hm.Record) rateSet {
	cur := map[string]float64{}
	for _, r := range recs {
		for name, m := range r.Metrics {
			if m.Type == "counter" {
				cur[r.ID+"\x00"+name] = m.Value
			}
		}
	}
	key := b.Target.ID + "\x00" + string(b.Group)
	legacyState.Lock()
	defer legacyState.Unlock()
	prev := legacyState.samples[key]
	if prev != nil {
		if prev.batch == b.ID {
			return prev.rates
		}
		if !b.ObservedAt.After(prev.at) {
			return nil
		}
	}
	next := &rateSample{batch: b.ID, at: b.ObservedAt, values: cur, rates: rateSet{}}
	if prev != nil {
		dt := b.ObservedAt.Sub(prev.at).Seconds()
		for k, v := range cur {
			if p, ok := prev.values[k]; ok && v >= p {
				next.rates[k] = (v - p) / dt
			}
		}
		if len(b.Records) == 0 && len(b.Changes) > 0 { // changes-only batches omit unchanged records
			for k, v := range prev.values {
				if _, ok := cur[k]; !ok {
					next.values[k] = v
				}
			}
			for _, c := range b.Changes {
				if c.Operation == "removed" {
					for k := range next.values {
						if strings.HasPrefix(k, c.ID+"\x00") {
							delete(next.values, k)
						}
					}
				}
			}
		}
	}
	legacyState.samples[key] = next
	return next.rates
}

func batchRecords(b hm.Batch) []hm.Record {
	out := append([]hm.Record(nil), b.Records...)
	seen := make(map[string]bool, len(out))
	for _, r := range out {
		seen[r.ID] = true
	}
	for _, c := range b.Changes {
		if c.Record != nil && c.Operation != "removed" && !seen[c.Record.ID] {
			seen[c.Record.ID] = true
			out = append(out, *c.Record)
		}
	}
	return out
}

func legacyMapped(b hm.Batch) bool {
	switch b.Group {
	case hm.System, hm.Storage, hm.Network, hm.Processes, hm.Services, hm.Ping, hm.IIS:
		return true
	}
	return isVSphere(b) || b.Group == hm.Hypervisor && onVCenterAppliance(b)
}

type mapper struct {
	b     hm.Batch
	at    uint64
	out   []*metrics.Metric
	recs  []hm.Record
	rates rateSet
	facts hostFacts
}

// legacyMetrics returns the translated points of a batch legacyMapped accepts. Every such batch but
// ping carries the agentless.collection.success heartbeat; only a failed primary collection reports 0
// and marks the host failed, so one failing group does not. A ping batch has none because it succeeds
// exactly when the host is down, which would contradict the system heartbeat.
func legacyMetrics(b hm.Batch, recs []hm.Record, at uint64) []*metrics.Metric {
	m := &mapper{b: b, at: at, recs: recs}
	if b.Health.Status == "ignored" {
		// An excluded device sends only the outcome marker: collection.success=1 or cpu=0 would read as healthy.
		m.gauge("agentless.monitoring.outcome", "1", 1)
		return m.out
	}
	if b.Health.Status == "failed" {
		if primaryGroup(b) {
			m.gauge("agentless.collection.success", "1", 0)
		}
		if b.Group == hm.Hypervisor && !isVSphere(b) { // vMon unreadable: its services' states are unknown
			setFacts(factsKey(b), func(f *hostFacts) { f.vmon = nil })
		}
		return m.out
	}
	if b.Group != hm.Ping {
		m.gauge("agentless.collection.success", "1", 1)
	}
	m.rates = takeRates(b, recs)
	m.facts = getFacts(factsKey(b))
	switch b.Group {
	case hm.System:
		m.system()
	case hm.Storage:
		m.storage()
	case hm.Network:
		m.network()
	case hm.Processes:
		m.processes()
	case hm.Services:
		m.services()
	case hm.Ping:
		m.ping()
	case hm.IIS:
		m.iis()
	case hm.Hypervisor:
		if isVSphere(b) {
			m.hypervisor()
		} else { // the vMon services of the vCenter appliance the agent runs on
			m.applianceServices(m.recs, false)
			m.rememberVMon()
		}
	}
	return m.out
}

// gauge appends one single-point metric (as the generic path does, so request chunking still
// bounds points); labels are key/value pairs and empty values are dropped.
func (m *mapper) gauge(name, unit string, v float64, labels ...string) {
	m.point(name, unit, v, textAttributes(labels...))
}

func textAttributes(labels ...string) []*common.KeyValue {
	var attrs []*common.KeyValue
	for i := 0; i+1 < len(labels); i += 2 {
		if labels[i+1] != "" {
			attrs = append(attrs, textAttribute(labels[i], labels[i+1]))
		}
	}
	return attrs
}

func (m *mapper) point(name, unit string, v float64, attrs []*common.KeyValue) {
	if math.IsNaN(v) || math.IsInf(v, 0) {
		return
	}
	point := &metrics.NumberDataPoint{TimeUnixNano: m.at, Attributes: attrs, Value: &metrics.NumberDataPoint_AsDouble{AsDouble: v}}
	m.out = append(m.out, &metrics.Metric{Name: name, Unit: unit, Data: &metrics.Metric_Gauge{Gauge: &metrics.Gauge{DataPoints: []*metrics.NumberDataPoint{point}}}})
}

func val(r hm.Record, name string) (float64, bool) {
	v, ok := r.Metrics[name]
	return v.Value, ok
}

func attrString(r hm.Record, key string) string {
	switch v := r.Attributes[key].(type) {
	case nil:
		return ""
	case string:
		return v
	case json.Number:
		return v.String()
	case float64:
		return strconv.FormatFloat(v, 'f', -1, 64)
	case bool:
		return strconv.FormatBool(v)
	case int, int32, int64, uint32, uint64:
		return fmt.Sprint(v)
	}
	return ""
}

// attrStrings reads a list attribute whatever its Go type, including a list of {"addr": ...}
// objects (gopsutil interface addresses).
func attrStrings(r hm.Record, key string) []string {
	data, err := json.Marshal(r.Attributes[key])
	if err != nil {
		return nil
	}
	var items []any
	if json.Unmarshal(data, &items) != nil {
		return nil
	}
	var out []string
	for _, item := range items {
		switch v := item.(type) {
		case string:
			out = append(out, v)
		case map[string]any:
			if s, ok := v["addr"].(string); ok {
				out = append(out, s)
			}
		}
	}
	return out
}

func slug(s string) string {
	var b strings.Builder
	pending := false
	for _, c := range strings.ToLower(s) {
		if c >= 'a' && c <= 'z' || c >= '0' && c <= '9' {
			if pending && b.Len() > 0 {
				b.WriteByte('_')
			}
			pending = false
			b.WriteRune(c)
		} else {
			pending = true
		}
	}
	return b.String()
}

type gaugeSpec struct {
	metric, name, unit string
	scale              float64
}

// Gated on a positive reading, as the C++ mapper does; zero means not collected.
var hostGauges = []gaugeSpec{
	{"system.uptime", "uptime", "s", 1},
	{"system.cpu.load_average.1m", "load_1", "1", 1},
	{"system.cpu.load_average.5m", "load_5", "1", 1},
	{"system.cpu.load_average.15m", "load_15", "1", 1},
	{"system.memory.utilization", "memory_used_percent", "1", 0.01},
	{"system.paging.utilization", "swap_used_percent", "1", 0.01},
	{"agentless.cpu.cores", "cpu_cores", "1", 1},
	{"agentless.cpu.logical_processors", "cpu_logical_processors", "1", 1},
	{"agentless.cpu.handle_count", "cpu_handle_count", "1", 1},
	{"agentless.cpu.max_frequency_ghz", "cpu_max_frequency_ghz", "GHz", 1},
	{"agentless.cpu.min_frequency_ghz", "cpu_min_frequency_ghz", "GHz", 1},
	{"agentless.cpu.current_frequency_ghz", "cpu_current_frequency_ghz", "GHz", 1},
	{"system.cpu.threads", "cpu_thread_count", "1", 1},
	{"agentless.process.count", "process_count", "1", 1},
}

func (m *mapper) system() {
	for _, r := range m.recs {
		if r.ID != "host" {
			continue
		}
		m.hostRecord(r)
	}
	for _, r := range m.recs {
		if cpu, ok := strings.CutPrefix(r.ID, "cpu:"); ok {
			if v, ok := val(r, "usage_per_core"); ok {
				if c := attrString(r, "cpu"); c != "" {
					cpu = c
				}
				m.gauge("agentless.cpu.usage_per_core", "1", v/100, "cpu", cpu)
			}
		}
	}
}

func (m *mapper) hostRecord(r hm.Record) {
	if v, ok := val(r, "cpu_percent"); ok {
		m.gauge("system.cpu.utilization", "1", v/100)
	}
	for _, g := range hostGauges {
		if v, ok := val(r, g.name); ok && v > 0 {
			m.gauge(g.metric, g.unit, v*g.scale)
		}
	}
	if v, ok := val(r, "cpu_queue_length"); ok {
		m.gauge("system.cpu.queue_length", "{thread}", v)
	}
	m.usage(r, "system.memory.usage", "memory_used", "memory_total")
	m.usage(r, "system.paging.usage", "swap_used", "swap_total")

	cores, _ := val(r, "cpu_logical_processors")
	total, _ := val(r, "memory_total")
	res := map[string]string{
		"agentless.machine.id": attrString(r, "host_id"), "host.name": firstNonEmpty(attrString(r, "hostname"), attrString(r, "name")), "host.domain": attrString(r, "fqdn"),
		"os.name": attrString(r, "os_name"), "os.version": attrString(r, "os_version"), "os.kernel.version": attrString(r, "kernel_version"),
		"device.manufacturer": attrString(r, "manufacturer"), "device.model.name": attrString(r, "model"), "device.serial.number": attrString(r, "serial"),
		"agentless.logged_in_users": strings.Join(attrStrings(r, "logged_in_users"), ","),
	}
	if res["os.name"] == "" { // gopsutil's names for the local collector
		res["os.name"], res["os.version"] = attrString(r, "platform"), attrString(r, "platform_version")
	}
	res["agentless.platform.type"] = platformType(res["device.manufacturer"], res["device.model.name"], attrString(r, "virtualization"))
	setFacts(factsKey(m.b), func(f *hostFacts) {
		if onVCenterAppliance(m.b) {
			if f.res["agentless.vcenter.instance_uuid"] != "" {
				for _, key := range vcenterIdentity {
					res[key] = f.res[key]
				}
			} else {
				res["host.name"] = vcenterName(m.b, res["host.name"])
			}
		}
		f.res, f.cores, f.memTotal = res, cores, total
	})
	m.facts = getFacts(factsKey(m.b))
}

// usage emits used/total/free in the state-labelled shape of system.memory.usage and system.paging.usage.
func (m *mapper) usage(r hm.Record, name, usedKey, totalKey string) {
	used, _ := val(r, usedKey)
	total, _ := val(r, totalKey)
	if used > 0 {
		m.gauge(name, "By", used, "state", "used")
	}
	if total > 0 {
		m.gauge(name, "By", total, "state", "total")
		if total > used {
			m.gauge(name, "By", total-used, "state", "free")
		}
	}
}

func firstNonEmpty(values ...string) string {
	for _, v := range values {
		if v != "" {
			return v
		}
	}
	return ""
}

func platformType(vendor, model, virtualization string) string {
	if virtualization != "" {
		if virtualization == "none" {
			return "physical"
		}
		return "virtual"
	}
	text := strings.ToLower(vendor + " " + model)
	if strings.TrimSpace(text) == "" {
		return ""
	}
	for _, hint := range []string{"vmware", "virtualbox", "kvm", "qemu", "xen", "bochs", "parallels", "virtual machine", "hvm domu", "amazon ec2", "google compute"} {
		if strings.Contains(text, hint) {
			return "virtual"
		}
	}
	return "physical"
}

// Pseudo, virtual and image-backed filesystems are not capacity anyone manages; the C++ Linux
// collector skips the same set.
var pseudoFilesystems = map[string]bool{"squashfs": true, "tmpfs": true, "ramfs": true, "overlay": true, "overlayfs": true, "proc": true, "sysfs": true, "devtmpfs": true,
	"cgroup2": true, "cgroup": true, "autofs": true, "tracefs": true, "debugfs": true, "securityfs": true, "pstore": true, "bpf": true, "hugetlbfs": true, "mqueue": true,
	"fusectl": true, "configfs": true, "binfmt_misc": true, "efivarfs": true, "devpts": true, "devfs": true, "nsfs": true, "rpc_pipefs": true, "fuse.gvfsd-fuse": true,
	"fuse.portal": true, "iso9660": true, "udf": true}

func (m *mapper) storage() {
	seen := map[string]bool{}
	var usedSum, totalSum float64
	for _, r := range m.recs {
		if strings.HasPrefix(r.ID, "disk:") {
			m.disk(r)
			continue
		}
		fs := attrString(r, "filesystem")
		mount := attrString(r, "mountpoint")
		if mount == "" {
			mount = attrString(r, "device")
		}
		device := attrString(r, "device")
		total, hasTotal := val(r, "total")
		used, _ := val(r, "used")
		if pseudoFilesystems[fs] || !hasTotal || total <= 0 || used < 0 || used > total || mount == "" || seen["m:"+strings.ToLower(mount)] {
			continue
		}
		// One filesystem mounted at several paths would otherwise be counted once per mount.
		if strings.HasPrefix(device, "/dev/") && seen["d:"+device] {
			continue
		}
		seen["m:"+strings.ToLower(mount)], seen["d:"+device] = true, true
		free, ok := val(r, "free")
		if !ok {
			free = total - used
		}
		usedSum += used
		totalSum += total
		for _, p := range []struct {
			state string
			v     float64
		}{{"used", used}, {"total", total}, {"free", free}} {
			if p.v > 0 {
				m.gauge("system.filesystem.usage", "By", p.v, "state", p.state, "mountpoint", mount, "type", fs)
			}
		}
		if used > 0 {
			m.gauge("system.filesystem.utilization", "1", used/total, "mountpoint", mount, "type", fs)
		}
	}
	if totalSum > 0 {
		m.gauge("agentless.disk.usage", "By", totalSum, "state", "total")
		if usedSum > 0 {
			m.gauge("agentless.disk.usage", "By", usedSum, "state", "used")
		}
		if totalSum > usedSum {
			m.gauge("agentless.disk.usage", "By", totalSum-usedSum, "state", "free")
		}
		if usedSum > 0 {
			m.gauge("system.disk.utilization", "1", usedSum/totalSum)
		}
	}
}

func (m *mapper) disk(r hm.Record) {
	device := attrString(r, "disk")
	if device == "" {
		device = strings.TrimPrefix(r.ID, "disk:")
	}
	if v, ok := m.rates.get(r.ID, "read_bytes"); ok {
		m.gauge("system.disk.io", "By/s", v, "device", device, "direction", "read")
	}
	if v, ok := m.rates.get(r.ID, "write_bytes"); ok {
		m.gauge("system.disk.io", "By/s", v, "device", device, "direction", "write")
	}
	if v, ok := m.rates.get(r.ID, "io_time"); ok {
		m.gauge("system.disk.io_utilization", "1", math.Min(v, 1), "device", device)
	}
	reads, okR := m.rates.get(r.ID, "read_ops")
	writes, okW := m.rates.get(r.ID, "write_ops")
	if okR && okW {
		m.gauge("agentless.disk.iops", "1/s", reads+writes, "device", device)
	}
}

func (m *mapper) network() {
	var recvKib, sentKib, recvErr, sentErr float64
	var haveRates bool
	// On the vCenter appliance an interface's errors include its discarded packets, as the vCenter's
	// SSH reading counts them.
	withDrops := onVCenterAppliance(m.b)
	for _, r := range m.recs {
		// An SNMP device lists every interface it has; host collectors mark theirs with a scope.
		if attrString(r, "scope") != "host_interface" && m.b.Target.Transport != "snmp" {
			continue
		}
		name := firstNonEmpty(attrString(r, "interface"), attrString(r, "name"), r.ID)
		addrs := attrStrings(r, "addresses")
		ipv4 := attrString(r, "ipv4")
		var ipv6 string
		for _, a := range addrs {
			ip := net.ParseIP(strings.SplitN(a, "/", 2)[0])
			switch {
			case ip == nil:
			case ip.To4() != nil:
				if ipv4 == "" {
					ipv4 = ip.String()
				}
			case ipv6 == "" || strings.HasPrefix(strings.ToLower(ipv6), "fe80") && !ip.IsLinkLocalUnicast():
				ipv6 = ip.String()
			}
		}
		if state := attrString(r, "state"); state != "" && !strings.EqualFold(state, "up") || strings.HasPrefix(ipv4, "127.") || name == "lo" {
			continue
		}
		mac := strings.ToLower(strings.ReplaceAll(attrString(r, "mac_address"), "-", ":"))
		if target := m.b.Target.Address; target != "" && ipv4 == target && mac != "" {
			setFacts(factsKey(m.b), func(f *hostFacts) { f.mac = mac })
		}
		iface := []string{"agentless.network.interface.name", name, "agentless.network.interface.mac", mac,
			"agentless.network.interface.ipv4", ipv4, "agentless.network.interface.ipv6", ipv6}
		for _, d := range []struct{ direction, bytes, errors, drops string }{{"receive", "received_bytes", "receive_errors", "receive_drops"}, {"transmit", "sent_bytes", "send_errors", "send_drops"}} {
			if v, ok := val(r, d.bytes); ok {
				m.gauge("system.network.io", "By", v, append([]string{"device", name, "direction", d.direction}, iface...)...)
			}
			v, _ := val(r, d.errors)
			if withDrops {
				drops, _ := val(r, d.drops)
				v += drops
			}
			if v > 0 {
				m.gauge("system.network.errors", "1", v, "device", name, "direction", d.direction)
			}
		}
		// Kilobits per second divided by 1024, exactly as the C++ collectors computed it.
		kib := func(counter string) (float64, bool) {
			v, ok := m.rates.get(r.ID, counter)
			return v * 8 / 1024, ok
		}
		perMin := func(errors, drops string) float64 {
			v, _ := m.rates.get(r.ID, errors)
			if withDrops {
				d, _ := m.rates.get(r.ID, drops)
				v += d
			}
			return v * 60
		}
		if in, ok := kib("received_bytes"); ok {
			out, _ := kib("sent_bytes")
			inErr := perMin("receive_errors", "receive_drops")
			outErr := perMin("send_errors", "send_drops")
			haveRates = true
			recvKib, sentKib, recvErr, sentErr = recvKib+in, sentKib+out, recvErr+inErr, sentErr+outErr
			m.gauge("agentless.network.interface.received_kibs", "Kib/s", in, iface...)
			m.gauge("agentless.network.interface.sent_kibs", "Kib/s", out, iface...)
			m.gauge("agentless.network.interface.received_errors_per_min", "1", inErr, iface...)
			m.gauge("agentless.network.interface.sent_errors_per_min", "1", outErr, iface...)
		}
	}
	if !haveRates {
		return
	}
	m.throughput(recvKib, sentKib)
	if recvErr > 0 {
		m.gauge("agentless.network.errors_per_min.summary", "1", recvErr, "direction", "receive")
	}
	if sentErr > 0 {
		m.gauge("agentless.network.errors_per_min.summary", "1", sentErr, "direction", "transmit")
	}
}

// throughput emits the host's total network rates in KiB/s; a zero rate is left out.
func (m *mapper) throughput(received, sent float64) {
	if received > 0 {
		m.gauge("agentless.network.throughput.received_kibps", "KiBy/s", received)
	}
	if sent > 0 {
		m.gauge("agentless.network.throughput.sent_kibps", "KiBy/s", sent)
	}
	if received+sent > 0 {
		m.gauge("agentless.network.throughput.total_kibps", "KiBy/s", received+sent)
	}
}

// ping maps one echo round to the agentless.network.ping.* gauges; packet loss goes out as a ratio.
func (m *mapper) ping() {
	for _, r := range m.recs {
		sent, ok := val(r, "packets_sent")
		if r.ID != "ping" || !ok || sent <= 0 {
			continue
		}
		for _, g := range []struct{ metric, name, unit string }{
			{"agentless.network.ping.up", "up", "1"},
			{"agentless.network.ping.latency_ms", "latency_ms", "ms"},
			{"agentless.network.ping.jitter_ms", "jitter_ms", "ms"},
			{"agentless.network.ping.packets_sent", "packets_sent", "1"},
			{"agentless.network.ping.packets_received", "packets_received", "1"},
		} {
			if v, ok := val(r, g.name); ok {
				m.gauge(g.metric, g.unit, v)
			}
		}
		if v, ok := val(r, "packet_loss"); ok {
			m.gauge("agentless.network.ping.packet_loss", "1", v/100)
		}
	}
}

// cpuPercent is the share of the whole host (0-100) a process or service used since the last batch.
func (m *mapper) cpuPercent(r hm.Record, counters ...string) (float64, bool) {
	if m.facts.cores <= 0 {
		return 0, false
	}
	var seconds float64
	for _, c := range counters {
		v, ok := m.rates.get(r.ID, c)
		if !ok {
			return 0, false
		}
		seconds += v
	}
	return seconds / m.facts.cores * 100, true
}

const topProcesses = 25

func processState(raw string) string {
	switch s := strings.ToLower(raw); s {
	case "r", "s", "d", "i", "sleeping", "disk_sleep", "idle", "running":
		return "running"
	case "t", "z", "x", "zombie", "stopped":
		return "stopped"
	default:
		return s
	}
}

func processLabels(r hm.Record, detail bool, classes map[string]int) []string {
	class := "process." + slug(attrString(r, "name"))
	labels := []string{"process.pid", attrString(r, "pid"), "process.ppid", attrString(r, "parent_pid"), "process.command", attrString(r, "name"), "process.command_line", attrString(r, "command_line"), "process.class_id", class}
	if detail {
		labels = append(labels, "process.state", processState(attrString(r, "state")), "process.count", strconv.Itoa(classes[class]))
	}
	return labels
}

func (m *mapper) processes() {
	var procs []hm.Record
	classes := map[string]int{}
	var threads float64
	for _, r := range m.recs {
		if attrString(r, "pid") == "" {
			continue
		}
		procs = append(procs, r)
		classes["process."+slug(attrString(r, "name"))]++
		t, _ := val(r, "threads")
		threads += t
	}
	// The top lists are the largest processes by resident memory, as in the C++ detail block.
	ranked := append([]hm.Record(nil), procs...)
	sort.SliceStable(ranked, func(i, j int) bool {
		a, _ := val(ranked[i], "resident_memory")
		b, _ := val(ranked[j], "resident_memory")
		return a > b
	})
	if len(ranked) > topProcesses {
		ranked = ranked[:topProcesses]
	}
	for _, r := range ranked {
		labels := processLabels(r, false, nil)
		if pct, ok := m.cpuPercent(r, "cpu_user", "cpu_system"); ok && pct > 0 {
			m.gauge("process.cpu.utilization", "1", pct/100, labels...)
		}
		if v, ok := val(r, "resident_memory"); ok && v > 0 {
			m.gauge("process.memory.usage", "By", v, labels...)
			if m.facts.memTotal > 0 {
				m.gauge("process.memory.utilization", "1", v/m.facts.memTotal, labels...)
			}
		}
		if v, ok := val(r, "threads"); ok && v > 0 {
			m.gauge("process.threads", "1", v, labels...)
		}
	}
	for _, r := range procs {
		m.gauge("agentless.process.info", "1", 1, processLabels(r, true, classes)...)
	}
	for _, d := range []struct{ metric, counter string }{{"agentless.process.disk.read_bytes_per_sec", "read_bytes"}, {"agentless.process.disk.write_bytes_per_sec", "write_bytes"}} {
		top := append([]hm.Record(nil), procs...)
		sort.SliceStable(top, func(i, j int) bool {
			a, _ := m.rates.get(top[i].ID, d.counter)
			b, _ := m.rates.get(top[j].ID, d.counter)
			return a > b
		})
		for i, r := range top {
			if v, ok := m.rates.get(r.ID, d.counter); ok && v > 0 && i < topProcesses {
				m.gauge(d.metric, "By/s", v, processLabels(r, false, nil)...)
			}
		}
	}
	if !m.b.Health.Partial && len(procs) > 0 {
		m.gauge("agentless.process.count", "1", float64(len(procs)))
		if threads > 0 {
			m.gauge("agentless.process.thread_count", "1", threads)
		}
	}
}

func (m *mapper) services() {
	var svcs []hm.Record
	pidShare := map[string]int{}
	for _, r := range m.recs {
		if attrString(r, "name") == "" {
			continue
		}
		svcs = append(svcs, r)
		if pid := attrString(r, "pid"); pid != "" && pid != "0" {
			pidShare[pid]++
		}
	}
	var running, stopped, failed float64
	for _, r := range svcs {
		up, _ := val(r, "up")
		expected, _ := val(r, "expected_running")
		switch {
		case up >= 1:
			running++
		case expected >= 1:
			failed++
			stopped++
		default:
			stopped++
		}
		state := attrString(r, "state")
		if state == "" {
			state = attrString(r, "active_state")
		}
		startType := attrString(r, "start_mode")
		if startType == "" {
			startType = attrString(r, "unit_file_state")
		}
		pid := attrString(r, "pid")
		if pid == "0" {
			pid = ""
		}
		name := attrString(r, "name")
		labels := []string{"service.name", name, "service.state", state, "service.display_name", attrString(r, "display_name"),
			"service.class_id", "service." + slug(name), "service.start_type", startType, "service.type", attrString(r, "service_type"),
			"service.account", attrString(r, "account"), "service.path", attrString(r, "path"), "service.depends_on", attrString(r, "depends_on"), "service.pid", pid}
		g := func(metric, unit, key string) {
			if v, ok := val(r, key); ok {
				m.gauge(metric, unit, v, labels...)
			}
		}
		g("agentless.service.up", "1", "up")
		g("agentless.service.expected_running", "1", "expected_running")
		g("agentless.service.uptime", "s", "uptime")
		g("agentless.service.restarts", "1", "restarts")
		g("agentless.service.exit_code", "1", "exit_code")
		if window, ok := val(r, "restart_window_hours"); ok && window > 0 {
			restarts, _ := val(r, "restarts")
			perDay := restarts / window * 24
			m.gauge("agentless.service.failure_frequency", "1/d", perDay, labels...)
			m.gauge("agentless.service.restart_frequency", "1/h", perDay/24, labels...)
			m.gauge("agentless.service.restart_window_hours", "h", window, labels...)
		}
		_, hasCPU := val(r, "cpu_time")
		memory, hasMem := val(r, "working_set")
		if !hasCPU && !hasMem {
			continue
		}
		if pct, ok := m.cpuPercent(r, "cpu_time"); ok {
			m.gauge("agentless.service.cpu.utilization", "%", pct, labels...)
		}
		if hasMem {
			m.gauge("agentless.service.memory.usage", "By", memory, labels...)
			if m.facts.memTotal > 0 {
				m.gauge("agentless.service.memory.utilization", "%", memory/m.facts.memTotal*100, labels...)
			}
		}
		if v, ok := m.rates.get(r.ID, "read_bytes"); ok {
			m.gauge("agentless.service.disk.read_bytes_per_sec", "By/s", v, labels...)
		}
		if v, ok := m.rates.get(r.ID, "write_bytes"); ok {
			m.gauge("agentless.service.disk.write_bytes_per_sec", "By/s", v, labels...)
		}
		g("agentless.service.thread_count", "1", "thread_count")
		g("agentless.service.handle_count", "1", "handle_count")
		if pid != "" {
			m.gauge("agentless.service.process_count", "1", float64(pidShare[pid]), labels...)
		}
		g("agentless.service.shared_process", "1", "shared_process")
	}
	count := float64(len(svcs))
	if onVCenterAppliance(m.b) { // its vMon services count too, each once
		units := map[string]bool{}
		for _, r := range svcs {
			units[attrString(r, "name")] = true
		}
		for _, s := range m.facts.vmon {
			if units[s.name] || units[s.name+".service"] {
				continue
			}
			up, down, broken := vmonTally(s.state, s.startType)
			count, running, stopped, failed = count+1, running+up, stopped+down, failed+broken
		}
	}
	if len(svcs) > 0 && !m.b.Health.Partial {
		m.gauge("agentless.service.count", "1", count)
		m.gauge("agentless.service.running_count", "1", running)
		m.gauge("agentless.service.stopped_count", "1", stopped)
		m.gauge("agentless.service.failed_count", "1", failed)
	}
}

func hostType(class asset.Class, os string) string {
	windows := strings.EqualFold(os, "windows")
	switch class {
	case asset.DomainController:
		return "Domain Controller"
	case asset.Server, asset.VirtualMachine:
		if windows {
			return "Windows Server"
		}
		return "Linux Server"
	case asset.Workstation:
		if windows {
			return "Windows Workstation"
		}
		return "Linux Workstation"
	case asset.Hypervisor:
		return "Hypervisor"
	case asset.VirtualizationManager:
		return "Virtualization Manager"
	case asset.NetworkDevice:
		return "Network Device"
	case asset.Firewall:
		return "Firewall"
	case asset.Wireless:
		return "Wireless Infrastructure"
	case asset.Printer, asset.IoT:
		return "Printer/IoT Appliance"
	case asset.Unknown, "":
		if strings.EqualFold(os, "network") {
			return "Network Device"
		}
	}
	return ""
}

func errorSituation(code string) string {
	switch code {
	case "collection_timeout", "delivery_timeout":
		return "timeout"
	case "permission_denied", "credentials_unavailable":
		return "auth_failed"
	case "dns_failed":
		return "device_unreachable"
	case "unsupported", "dependency_missing":
		return "config_error"
	case "invalid_result":
		return "parse_error"
	case "":
		return ""
	}
	return "unknown"
}

// legacyResource builds the resource attributes of the C++ mapper that this agent can derive.
// Identity fields come from the target's latest system batch, so every group's documents carry them.
func legacyResource(b hm.Batch) []*common.KeyValue {
	if primaryGroup(b) {
		failure := ""
		if b.Health.Status == "failed" {
			failure = b.Health.Code
			if failure == "" {
				failure = "unknown"
			}
		}
		setFacts(factsKey(b), func(f *hostFacts) { f.failure = failure })
	}
	id := factsKey(b)
	f := getFacts(id)
	ignored := b.Health.Status == "ignored"
	failed := f.failure != "" && !ignored
	transport := b.Target.Transport
	if onVCenterAppliance(b) {
		transport = "vsphere" // a vCenter appliance is the vCenter's resource, whichever group reports
	}
	ip := b.Target.Address
	if transport == "vsphere" {
		ip = hm.AddressHost(ip)
	}
	if ip == "" && net.ParseIP(id) != nil {
		ip = id
	}
	osType := strings.ToLower(b.Target.OS)
	if f.res["os.type"] != "" {
		osType = f.res["os.type"]
	}
	class := b.Target.Class
	if f.vcenter {
		class = asset.VirtualizationManager
	}
	name := f.res["host.name"]
	for _, fallback := range []string{b.Target.Labels["hostname"], b.Target.Address, id} {
		if name == "" {
			name = fallback
		}
	}
	protocol := ""
	if !failed && !ignored {
		protocol = map[string]string{"winrm": "WinRM", "ssh": "SSH", "snmp": "SNMP", "vsphere": "vSphere"}[transport]
	}
	status := "monitoring"
	if failed {
		status = "failed"
	} else if ignored {
		status = "ignored"
	}
	pairs := []string{"host.name", name, "host.id", id, "agentless.machine.id", f.res["agentless.machine.id"], "host.ip", ip, "host.mac", f.mac,
		"host.domain", f.res["host.domain"], "host.type", hostType(class, osType), "os.type", osType, "os.name", f.res["os.name"], "os.version", f.res["os.version"],
		"os.kernel.version", f.res["os.kernel.version"], "device.manufacturer", f.res["device.manufacturer"], "device.model.name", f.res["device.model.name"],
		"device.serial.number", f.res["device.serial.number"], "agentless.platform.type", f.res["agentless.platform.type"],
		"agent.id", b.CollectorID, "service.name", "ceburu-host-monitor", "telemetry.sdk.name", "ceburu.agentless", "telemetry.sdk.language", "go",
		"agentless.protocol", protocol, "agentless.logged_in_users", f.res["agentless.logged_in_users"], "agentless.monitoring.status", status}
	if failed {
		pairs = append(pairs, "agentless.monitoring.error_situation", errorSituation(f.failure))
	}
	for _, key := range vsphereResourceKeys {
		pairs = append(pairs, key, f.res[key])
	}
	if transport != "vsphere" && class != asset.Hypervisor && class != asset.VirtualizationManager {
		pairs = append(pairs, vmGuestAttributes(ip)...)
	}
	pairs = append(pairs, "ceburu.transport", transport)
	attrs := iisResource(f.iis)
	for i := 0; i < len(pairs); i += 2 {
		if pairs[i+1] != "" {
			attrs = append(attrs, textAttribute(pairs[i], pairs[i+1]))
		}
	}
	if secondary := b.Target.Labels["secondary_ips"]; secondary != "" { // a target created for a vCenter VM
		var values []*common.AnyValue
		for _, ip := range strings.Split(secondary, ",") {
			values = append(values, &common.AnyValue{Value: &common.AnyValue_StringValue{StringValue: ip}})
		}
		attrs = append(attrs, &common.KeyValue{Key: "agentless.host.secondary_ips", Value: &common.AnyValue{Value: &common.AnyValue_ArrayValue{ArrayValue: &common.ArrayValue{Values: values}}}})
	}
	for _, key := range sortedKeys(b.Target.Labels) {
		attrs = append(attrs, textAttribute("ceburu.target.label."+key, b.Target.Labels[key]))
	}
	return attrs
}
