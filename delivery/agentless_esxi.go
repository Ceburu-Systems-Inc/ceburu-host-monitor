package delivery

import (
	"encoding/json"
	"slices"
	"sort"
	"strconv"
	"strings"

	common "go.opentelemetry.io/proto/otlp/common/v1"

	hm "github.com/Ceburu-Systems-Inc/ceburu-host-monitor"
)

const mib = 1 << 20

// isVSphere is true for the batches that carry ESXi/vCenter inventory; libvirt and Hyper-V batches
// have no legacy vocabulary and keep the generic names.
func isVSphere(b hm.Batch) bool {
	return b.Group == hm.Hypervisor && b.Target.Transport == "vsphere"
}

// primaryGroup is the group whose failure means the whole host failed: system everywhere, and the
// hypervisor group on a vSphere target, which has no system group. On a vCenter appliance the
// operating system's system group decides, so a vCenter API failure does not fail the appliance.
func primaryGroup(b hm.Batch) bool {
	return b.Group == hm.System || isVSphere(b) && !onVCenterAppliance(b)
}

func attrMaps(r hm.Record, key string) []map[string]any {
	data, err := json.Marshal(r.Attributes[key])
	if err != nil {
		return nil
	}
	var out []map[string]any
	if json.Unmarshal(data, &out) != nil {
		return nil
	}
	return out
}

func mapText(m map[string]any, key string) string {
	s, _ := m[key].(string)
	return s
}

func ratio(part, whole float64) float64 {
	if whole <= 0 {
		return 0
	}
	return part / whole
}

func statusGauge(text string, healthy string) float64 {
	if strings.EqualFold(text, healthy) {
		return 1
	}
	return 0
}

// hypervisor maps a vSphere batch to agentless.esxi.* (plus the generic heartbeat, CPU and memory
// series every host carries). A vCenter batch maps to agentless.esxi.* only per managed host (see
// managedHosts); here it gets agentless.vcenter.*.
func (m *mapper) hypervisor() {
	if vcenterBatch(m.b, m.recs) {
		m.vcenter()
		return
	}
	var hosts, vms, datastores, snapshots, inventory []hm.Record
	for _, r := range m.recs {
		switch attrString(r, "kind") {
		case "hypervisor_host":
			hosts = append(hosts, r)
		case "virtual_machine":
			vms = append(vms, r)
		case "datastore":
			datastores = append(datastores, r)
		case "vm_snapshot":
			snapshots = append(snapshots, r)
		case "physical_nic", "virtual_switch", "port_group", "vmkernel_adapter", "storage_adapter", "scsi_lun", "multipath":
			inventory = append(inventory, r)
		}
	}
	sort.Slice(hosts, func(i, j int) bool { return hosts[i].ID < hosts[j].ID })
	if len(hosts) > 0 {
		m.esxiHost(hosts[0])
		m.esxiGeneric(hosts[0], datastores)
		for _, r := range inventory {
			if strings.HasPrefix(r.ID, hosts[0].ID+":") {
				m.esxiInventory(r)
			}
		}
	}
	if len(hosts) > 0 || len(vms) > 0 {
		m.gauge("agentless.esxi.vm.count", "1", float64(len(vms)))
	}
	for _, r := range vms {
		m.esxiVM(r)
	}
	for _, r := range snapshots {
		m.esxiSnapshot(r)
	}
	for _, r := range datastores {
		m.esxiDatastore(r)
	}
	if len(datastores) > 0 {
		m.gauge("agentless.esxi.datastore.count", "1", float64(len(datastores)))
	}
}

// esxiGeneric fills the generic filesystem, disk and throughput families from the host's own
// figures, as the C++ collector's generic rows do. A shared datastore is left out of the
// filesystems so its capacity is not counted once per host that mounts it.
func (m *mapper) esxiGeneric(host hm.Record, datastores []hm.Record) {
	var volumes []hm.Record
	for _, d := range datastores {
		capacity, ok := val(d, "storage.capacity")
		free, hasFree := val(d, "storage.free")
		if attrString(d, "shared") == "true" || !ok || !hasFree || capacity <= 0 {
			continue
		}
		volumes = append(volumes, hm.Record{ID: d.ID, Attributes: map[string]any{"mountpoint": attrString(d, "name"), "filesystem": attrString(d, "storage_type")},
			Metrics: map[string]hm.Metric{"total": {Value: capacity}, "used": {Value: max(capacity-free, 0)}, "free": {Value: free}}})
	}
	fs := *m
	fs.recs = volumes
	fs.storage()
	m.out = fs.out
	read, readKnown := val(host, "perf.disk.read")
	write, writeKnown := val(host, "perf.disk.write")
	readIOPS, readIOPSKnown := val(host, "perf.disk.read_iops")
	writeIOPS, writeIOPSKnown := val(host, "perf.disk.write_iops")
	if readKnown || writeKnown || readIOPSKnown || writeIOPSKnown {
		m.gauge("system.disk.io", "By/s", read*1024, "device", "host", "direction", "read")
		m.gauge("system.disk.io", "By/s", write*1024, "device", "host", "direction", "write")
		m.gauge("system.disk.io_utilization", "1", 0, "device", "host")
		m.gauge("agentless.disk.iops", "1/s", readIOPS+writeIOPS, "device", "host")
	}
	received, _ := val(host, "net.received")
	sent, _ := val(host, "net.transmitted")
	m.throughput(received, sent)
}

func (m *mapper) esxiHost(r hm.Record) {
	cores, _ := val(r, "cpu.core_count")
	hz, _ := val(r, "cpu.frequency")
	usedHz, hasUsed := val(r, "cpu.used")
	memTotal, _ := val(r, "memory.total")
	memUsed, hasMem := val(r, "memory.used")
	uptime, hasUptime := val(r, "uptime")
	capacityMHz := cores * hz / 1e6

	res := map[string]string{
		"host.name": firstNonEmpty(attrString(r, "hostname"), attrString(r, "name")), "host.domain": attrString(r, "domain"),
		"os.name": attrString(r, "product"), "os.version": attrString(r, "version"), "agentless.machine.id": attrString(r, "hardware_uuid"),
		"device.manufacturer": firstNonEmpty(attrString(r, "vendor"), attrString(r, "system_vendor")), "device.model.name": firstNonEmpty(attrString(r, "model"), attrString(r, "system_model")),
		"device.serial.number": attrString(r, "system_serial"), "agentless.platform.type": "physical",
	}
	setFacts(m.b.Target.ID, func(f *hostFacts) { f.res, f.cores, f.memTotal = res, cores, memTotal })
	m.facts = getFacts(m.b.Target.ID)

	if hasUsed && capacityMHz > 0 {
		m.gauge("system.cpu.utilization", "1", usedHz/1e6/capacityMHz)
	}
	if hasMem {
		m.usage(r, "system.memory.usage", "memory.used", "memory.total")
		if memTotal > 0 {
			m.gauge("system.memory.utilization", "1", memUsed/memTotal)
		}
	}
	if hasUptime && uptime > 0 {
		m.gauge("system.uptime", "s", uptime)
	}

	m.gauge("agentless.esxi.overall_status", "1", statusGauge(attrString(r, "status"), "green"), "agentless.esxi.overall_status_text", attrString(r, "status"))
	m.gauge("agentless.esxi.connection_state", "1", statusGauge(attrString(r, "connection_state"), "connected"), "agentless.esxi.connection_state_text", attrString(r, "connection_state"))
	m.gauge("agentless.esxi.power_state", "1", statusGauge(attrString(r, "power_state"), "poweredOn"), "agentless.esxi.power_state_text", attrString(r, "power_state"))
	m.gauge("agentless.esxi.maintenance_mode", "1", statusGauge(attrString(r, "maintenance_mode"), "true"))
	m.gauge("agentless.esxi.reboot_required", "1", statusGauge(attrString(r, "reboot_required"), "true"))
	if capacityMHz > 0 {
		m.gauge("agentless.esxi.cpu.capacity", "MHz", capacityMHz)
		m.gauge("agentless.esxi.cpu.used", "MHz", usedHz/1e6)
		m.gauge("agentless.esxi.cpu.available", "MHz", max(capacityMHz-usedHz/1e6, 0))
		m.gauge("agentless.esxi.cpu.utilization", "1", math01(usedHz/1e6/capacityMHz))
		m.gauge("agentless.esxi.cpu.mhz", "MHz", hz/1e6)
	}
	if cores > 0 {
		m.gauge("agentless.esxi.cpu.cores", "1", cores)
		sockets, _ := val(r, "cpu.socket_count")
		threads, _ := val(r, "cpu.thread_count")
		m.gauge("agentless.esxi.cpu.sockets", "1", sockets)
		m.gauge("agentless.esxi.cpu.threads", "1", threads)
	}
	if memTotal > 0 {
		m.gauge("agentless.esxi.memory.capacity", "MBy", memTotal/mib)
		m.gauge("agentless.esxi.memory.used", "MBy", memUsed/mib)
		m.gauge("agentless.esxi.memory.available", "MBy", max(memTotal-memUsed, 0)/mib)
		m.gauge("agentless.esxi.memory.utilization", "1", ratio(memUsed, memTotal))
	}
	if hasUptime && uptime > 0 {
		m.gauge("agentless.esxi.uptime", "s", uptime)
	}
	m.gauge("agentless.esxi.host", "1", 1, "agentless.esxi.version", attrString(r, "version"), "agentless.esxi.build", attrString(r, "build"),
		"agentless.esxi.product", attrString(r, "product"), "agentless.esxi.cpu_model", attrString(r, "cpu_model"), "agentless.esxi.boot_time", attrString(r, "boot_time"))
	m.gauge("agentless.esxi.system.standalone", "1", statusGauge(attrString(r, "standalone"), "true"))
	m.gauge("agentless.esxi.ntp.configured", "1", statusGauge(attrString(r, "ntp_configured"), "true"))
	m.gauge("agentless.esxi.ntp.running", "1", statusGauge(attrString(r, "ntp_running"), "true"))
	if _, known := r.Attributes["firewall_incoming_blocked"]; known {
		m.gauge("agentless.esxi.firewall.incoming_blocked", "1", statusGauge(attrString(r, "firewall_incoming_blocked"), "true"))
		m.gauge("agentless.esxi.firewall.outgoing_blocked", "1", statusGauge(attrString(r, "firewall_outgoing_blocked"), "true"))
	}
	// A standalone host keeps the series it has always published; a host a vCenter reports carries
	// the vCenter collector's fuller labels.
	managed := attrString(r, "owner") == "vcenter"
	info := []string{"esxi.system.api_version", attrString(r, "api_version"), "esxi.system.uuid", attrString(r, "hardware_uuid"),
		"esxi.system.managed_by", attrString(r, "managed_by"), "esxi.system.license_product", attrString(r, "license_product"),
		"esxi.system.license_version", attrString(r, "license_version")}
	if managed {
		info = append(info, "esxi.system.os_type", attrString(r, "os_type"), "esxi.system.timezone", attrString(r, "timezone"),
			"esxi.system.ntp_servers", attrString(r, "ntp_servers"))
	}
	m.gauge("agentless.esxi.system.info", "1", 1, info...)
	for _, svc := range attrMaps(r, "services") {
		required, _ := svc["required"].(bool)
		running, _ := svc["running"].(bool)
		m.gauge("agentless.esxi.service.running", "1", statusGauge(strconv.FormatBool(running), "true"), "esxi.service.key", mapText(svc, "key"),
			"esxi.service.label", mapText(svc, "label"), "esxi.service.policy", mapText(svc, "policy"), "esxi.service.required", strconv.FormatBool(required))
	}
	if config := []string{"esxi.net.hostname", attrString(r, "hostname"), "esxi.net.domain", attrString(r, "domain"), "esxi.net.gateway", attrString(r, "gateway"),
		"esxi.net.dns_servers", attrString(r, "dns_servers"), "esxi.net.search_domains", attrString(r, "search_domains")}; managed && len(textAttributes(config...)) > 0 {
		m.gauge("agentless.esxi.net.config", "1", 1, config...)
	} else if name := attrString(r, "hostname"); !managed && name != "" {
		m.gauge("agentless.esxi.net.config", "1", 1, "esxi.net.hostname", name, "esxi.net.domain", attrString(r, "domain"))
	}
	for _, c := range attrMaps(r, "core_usage") {
		if usage, ok := c["usage"].(float64); ok {
			m.gauge("agentless.esxi.cpu.core.usage", "1", usage, "esxi.cpu.core", mapText(c, "core"))
		}
	}
	m.esxiPerf(r, managed)
	m.esxiHealth(r)
}

// esxiHostPerf maps the host's windowed counters to agentless.esxi.perf.*; the Go collector's
// earlier names (disk.latency, disk.kernel_latency) are kept as they were published.
var esxiHostPerf = []struct{ record, metric, unit string }{
	{"perf.cpu.ready", "cpu.ready", "ms"}, {"perf.cpu.costop", "cpu.costop", "ms"}, {"perf.cpu.usage", "cpu.usage", "1"},
	{"perf.cpu.utilization", "cpu.utilization", "1"}, {"perf.cpu.core_utilization", "cpu.core_utilization", "1"}, {"perf.cpu.latency", "cpu.latency", "1"},
	{"perf.cpu.demand", "cpu.demand", "MHz"}, {"perf.cpu.reserved_capacity", "cpu.reserved_capacity", "MHz"},
	{"perf.memory.active", "memory.active", "MBy"}, {"perf.memory.consumed", "memory.consumed", "MBy"}, {"perf.memory.granted", "memory.granted", "MBy"},
	{"perf.memory.ballooned", "memory.ballooned", "MBy"}, {"memory.swap_used", "memory.swap_used", "MBy"}, {"perf.memory.compressed", "memory.compressed", "MBy"},
	{"perf.memory.shared", "memory.shared", "MBy"}, {"perf.memory.shared_saved", "memory.shared_saved", "MBy"}, {"perf.memory.overhead", "memory.overhead", "MBy"},
	{"perf.memory.vmkernel", "memory.vmkernel", "MBy"}, {"perf.memory.unreserved", "memory.unreserved", "MBy"},
	{"perf.memory.swap_in_rate", "memory.swap_in_rate", "KiBy/s"}, {"perf.memory.swap_out_rate", "memory.swap_out_rate", "KiBy/s"}, {"perf.memory.latency", "memory.latency", "1"},
	{"perf.disk.usage", "disk.usage", "KiBy/s"}, {"perf.disk.read", "disk.read", "KiBy/s"}, {"perf.disk.write", "disk.write", "KiBy/s"},
	{"perf.disk.read_iops", "disk.read_iops", "1/s"}, {"perf.disk.write_iops", "disk.write_iops", "1/s"}, {"perf.disk.commands", "disk.commands", "1/s"},
	{"disk.latency", "disk.latency", "ms"}, {"disk.latency_max", "disk.latency_max", "ms"}, {"perf.disk.latency_device", "disk.latency_device", "ms"},
	{"disk.kernel_latency", "disk.kernel_latency", "ms"}, {"perf.disk.latency_queue", "disk.latency_queue", "ms"},
	{"perf.disk.commands_aborted", "disk.commands_aborted", "1"}, {"perf.disk.bus_resets", "disk.bus_resets", "1"},
	{"perf.net.usage", "net.usage", "KiBy/s"}, {"net.received", "net.received", "KiBy/s"}, {"net.transmitted", "net.transmitted", "KiBy/s"},
	{"perf.net.packets_rx", "net.packets_rx", "1"}, {"perf.net.packets_tx", "net.packets_tx", "1"}, {"perf.net.dropped_rx", "net.dropped_rx", "1"},
	{"perf.net.dropped_tx", "net.dropped_tx", "1"}, {"perf.net.errors_rx", "net.errors_rx", "1"}, {"perf.net.errors_tx", "net.errors_tx", "1"},
}

// esxiPerf emits the host counters. Through a vCenter they are windowed, and each carries the window
// it covers: summation counters are totals over it. A standalone host's are single samples, unlabeled.
func (m *mapper) esxiPerf(r hm.Record, windowed bool) {
	var window []string
	if windowed {
		window = []string{"esxi.perf.sample_count", attrString(r, "perf_sample_count"), "esxi.perf.window_seconds", attrString(r, "perf_window_seconds"),
			"esxi.perf.interval_seconds", attrString(r, "perf_interval_seconds")}
	}
	if v, ok := val(r, "perf.memory.state"); ok {
		state := map[float64]string{0: "high", 1: "soft", 2: "hard", 3: "low"}[v]
		m.gauge("agentless.esxi.perf.memory.state", "1", v, append(slices.Clone(window), "agentless.esxi.perf.memory.state_text", firstNonEmpty(state, "unknown"))...)
	}
	for _, p := range esxiHostPerf {
		if v, ok := val(r, p.record); ok {
			if p.unit == "MBy" {
				v /= mib
			}
			m.gauge("agentless.esxi.perf."+p.metric, p.unit, v, window...)
		}
	}
	seconds, _ := strconv.ParseFloat(attrString(r, "perf_window_seconds"), 64)
	received, rxKnown := val(r, "net.received")
	sent, txKnown := val(r, "net.transmitted")
	if (rxKnown || txKnown) && seconds > 0 {
		m.gauge("agentless.esxi.perf.net.bytes_rx", "By", received*1024*seconds, window...)
		m.gauge("agentless.esxi.perf.net.bytes_tx", "By", sent*1024*seconds, window...)
	}
	if v, ok := val(r, "perf.power"); ok {
		m.gauge("agentless.esxi.perf.power", "W", v, window...)
	}
}

// esxiHealth maps the hardware sensors, component status and BIOS/system identity.
func (m *mapper) esxiHealth(r hm.Record) {
	if r.Attributes["health_collected"] != true {
		return
	}
	sensors := attrMaps(r, "sensors")
	m.gauge("agentless.esxi.sensor.supported", "1", statusGauge(strconv.FormatBool(len(sensors) > 0), "true"))
	for _, s := range sensors {
		labels := []string{"esxi.sensor.name", mapText(s, "name"), "esxi.sensor.type", mapText(s, "type"), "esxi.sensor.unit", mapText(s, "unit"),
			"esxi.sensor.health_text", mapText(s, "health")}
		if reading, ok := s["reading"].(float64); ok {
			m.gauge("agentless.esxi.sensor.reading", "1", reading, labels...)
		}
		m.gauge("agentless.esxi.sensor.health", "1", statusGauge(mapText(s, "health"), "green"), labels...)
	}
	for _, c := range attrMaps(r, "components") {
		m.gauge("agentless.esxi.component.health", "1", statusGauge(mapText(c, "status"), "green"), "esxi.component.group", mapText(c, "group"),
			"esxi.component.name", mapText(c, "name"), "esxi.component.status_text", mapText(c, "status"))
	}
	if info := []string{"esxi.bios.version", attrString(r, "bios_version"), "esxi.bios.release_date", attrString(r, "bios_release_date"),
		"esxi.system.vendor", attrString(r, "system_vendor"), "esxi.system.model", attrString(r, "system_model"), "esxi.system.serial", attrString(r, "system_serial")}; len(textAttributes(info...)) > 0 {
		m.gauge("agentless.esxi.hardware.info", "1", 1, info...)
	}
}

func math01(v float64) float64 { return min(max(v, 0), 1) }

func vmLabels(r hm.Record) []string {
	return []string{"esxi.vm.instance_uuid", attrString(r, "instance_uuid"), "esxi.vm.uuid", attrString(r, "uuid"), "esxi.vm.moref", attrString(r, "moref"),
		"esxi.vm.name", attrString(r, "name"), "esxi.vm.power_state", attrString(r, "state"), "esxi.vm.guest_os", attrString(r, "guest_os"), "esxi.vm.guest_ip", attrString(r, "guest_ip")}
}

func (m *mapper) esxiVM(r hm.Record) {
	labels := vmLabels(r)
	m.gauge("agentless.esxi.vm.power_state", "1", statusGauge(attrString(r, "state"), "poweredOn"), labels...)
	emit := func(metric, unit, name string, scale float64) {
		if v, ok := val(r, name); ok {
			m.gauge(metric, unit, v*scale, labels...)
		}
	}
	if v, ok := val(r, "cpu.configured_count"); ok && v > 0 {
		m.gauge("agentless.esxi.vm.vcpu", "1", v, labels...)
	}
	if v, ok := val(r, "memory.configured"); ok && v > 0 {
		m.gauge("agentless.esxi.vm.memory.configured", "MBy", v/mib, labels...)
	}
	emit("agentless.esxi.vm.cpu.usage", "1", "cpu.usage", 0.01)
	emit("agentless.esxi.vm.cpu.demand", "MHz", "cpu.demand", 1e-6)
	emit("agentless.esxi.vm.cpu.ready", "ms", "cpu.ready", 1)
	emit("agentless.esxi.vm.cpu.costop", "ms", "cpu.costop", 1)
	emit("agentless.esxi.vm.memory.active", "MBy", "memory.used", 1/float64(mib))
	emit("agentless.esxi.vm.memory.consumed", "MBy", "memory.consumed", 1/float64(mib))
	emit("agentless.esxi.vm.memory.shared", "MBy", "memory.shared", 1/float64(mib))
	emit("agentless.esxi.vm.memory.ballooned", "MBy", "memory.ballooned", 1/float64(mib))
	emit("agentless.esxi.vm.memory.swapped", "MBy", "memory.swapped", 1/float64(mib))
	emit("agentless.esxi.vm.disk.read", "KiBy/s", "disk.read", 1)
	emit("agentless.esxi.vm.disk.write", "KiBy/s", "disk.write", 1)
	emit("agentless.esxi.vm.net.received", "KiBy/s", "net.received", 1)
	emit("agentless.esxi.vm.net.transmitted", "KiBy/s", "net.transmitted", 1)
	emit("agentless.esxi.vm.net.dropped_rx", "1", "net.dropped_rx", 1)
	emit("agentless.esxi.vm.net.dropped_tx", "1", "net.dropped_tx", 1)
	emit("agentless.esxi.vm.disk.latency_max", "ms", "disk.latency_max", 1)
	emit("agentless.esxi.vm.uptime", "s", "uptime", 1)
	emit("agentless.esxi.vm.storage.committed", "By", "storage.committed", 1)
	emit("agentless.esxi.vm.storage.uncommitted", "By", "storage.uncommitted", 1)
	// A VM without snapshots is the healthy state and must be reportable as zero.
	emit("agentless.esxi.vm.snapshot.count", "1", "snapshot.count", 1)
	if tools := attrString(r, "tools_status"); tools != "" {
		m.gauge("agentless.esxi.vm.tools_running", "1", statusGauge(tools, "guestToolsRunning"),
			append(append([]string{}, labels...), "esxi.vm.tools_status", tools, "esxi.vm.tools_version", attrString(r, "tools_version"))...)
	}
}

func (m *mapper) esxiSnapshot(r hm.Record) {
	labels := []string{"esxi.vm.instance_uuid", attrString(r, "vm_instance_uuid"), "esxi.vm.uuid", attrString(r, "vm_uuid"), "esxi.vm.moref", attrString(r, "vm_moref"),
		"esxi.vm.name", attrString(r, "vm_name"), "esxi.vm.power_state", attrString(r, "vm_state"), "esxi.vm.guest_os", attrString(r, "vm_guest_os"), "esxi.vm.guest_ip", attrString(r, "vm_guest_ip")}
	// Snapshot ids restart at 1 in every VM, and the backend keys the list on this label alone.
	id := attrString(r, "vm_instance_uuid") + "/" + attrString(r, "snapshot_id")
	m.gauge("agentless.esxi.vm.snapshot", "1", 1, append(labels, "esxi.vm.snapshot.name", attrString(r, "snapshot_name"), "esxi.vm.snapshot.id", id, "esxi.vm.snapshot.moref", attrString(r, "snapshot_moref"),
		"esxi.vm.snapshot.description", attrString(r, "snapshot_description"), "esxi.vm.snapshot.created_at", attrString(r, "snapshot_created_at"),
		"esxi.vm.snapshot.state", attrString(r, "snapshot_state"), "esxi.vm.snapshot.quiesced", attrString(r, "snapshot_quiesced"),
		"esxi.vm.snapshot.is_current", attrString(r, "snapshot_is_current"))...)
}

func (m *mapper) esxiDatastore(r hm.Record) {
	labels := textAttributes("esxi.datastore.name", attrString(r, "name"), "esxi.datastore.uuid", attrString(r, "uuid"), "esxi.datastore.type", attrString(r, "storage_type"))
	if shared, ok := r.Attributes["shared"].(bool); ok {
		labels = append(labels, &common.KeyValue{Key: "esxi.datastore.shared", Value: &common.AnyValue{Value: &common.AnyValue_BoolValue{BoolValue: shared}}})
	}
	labels = append(labels, textAttributes("esxi.datastore.maintenance_mode", attrString(r, "maintenance_mode"))...)
	m.point("agentless.esxi.datastore.accessible", "1", statusGauge(attrString(r, "accessible"), "true"), labels)
	if v, ok := val(r, "vm_count"); ok {
		m.point("agentless.esxi.datastore.vm_count", "1", v, labels)
	}
	if v, ok := val(r, "latency.read"); ok {
		m.point("agentless.esxi.datastore.read_latency", "ms", v, labels)
	}
	if v, ok := val(r, "latency.write"); ok {
		m.point("agentless.esxi.datastore.write_latency", "ms", v, labels)
	}
	capacity, hasCap := val(r, "storage.capacity")
	free, hasFree := val(r, "storage.free")
	if !hasCap || !hasFree {
		return
	}
	used := max(capacity-free, 0)
	m.point("agentless.esxi.datastore.capacity", "By", capacity, labels)
	m.point("agentless.esxi.datastore.used", "By", used, labels)
	m.point("agentless.esxi.datastore.free", "By", free, labels)
	m.point("agentless.esxi.datastore.utilization", "1", ratio(used, capacity), labels)
	if uncommitted, ok := val(r, "storage.uncommitted"); ok {
		m.point("agentless.esxi.datastore.provisioned", "By", used+uncommitted, labels)
		m.point("agentless.esxi.datastore.overprovisioned", "1", ratio(used+uncommitted, capacity), labels)
	}
}

func (m *mapper) esxiInventory(r hm.Record) {
	metric := func(name, out, unit string, labels []string) {
		if v, ok := val(r, name); ok {
			m.gauge(out, unit, v, labels...)
		}
	}
	switch attrString(r, "kind") {
	case "physical_nic":
		labels := []string{"esxi.nic.device", attrString(r, "device"), "esxi.nic.mac", attrString(r, "mac"), "esxi.nic.driver", attrString(r, "driver"),
			"esxi.nic.pci", attrString(r, "pci"), "esxi.nic.duplex", attrString(r, "duplex")}
		metric("link_up", "agentless.esxi.nic.link_up", "1", labels)
		metric("speed", "agentless.esxi.nic.speed", "Mbit/s", labels)
		metric("net.received", "agentless.esxi.nic.received", "KiBy/s", labels)
		metric("net.transmitted", "agentless.esxi.nic.transmitted", "KiBy/s", labels)
		metric("net.packets_rx", "agentless.esxi.nic.packets_rx", "1", labels)
		metric("net.packets_tx", "agentless.esxi.nic.packets_tx", "1", labels)
		metric("net.dropped_rx", "agentless.esxi.nic.dropped_rx", "1", labels)
		metric("net.dropped_tx", "agentless.esxi.nic.dropped_tx", "1", labels)
		metric("net.errors_rx", "agentless.esxi.nic.errors_rx", "1", labels)
		metric("net.errors_tx", "agentless.esxi.nic.errors_tx", "1", labels)
	case "virtual_switch":
		labels := []string{"esxi.vswitch.name", attrString(r, "name"), "esxi.vswitch.uplinks", attrString(r, "uplinks")}
		metric("ports", "agentless.esxi.vswitch.ports", "1", labels)
		metric("ports_available", "agentless.esxi.vswitch.ports_available", "1", labels)
		metric("mtu", "agentless.esxi.vswitch.mtu", "By", labels)
	case "port_group":
		metric("vlan", "agentless.esxi.portgroup.vlan", "1", []string{"esxi.portgroup.name", attrString(r, "name"), "esxi.portgroup.vswitch", attrString(r, "vswitch")})
	case "vmkernel_adapter":
		metric("mtu", "agentless.esxi.vmk.mtu", "By", []string{"esxi.vmk.device", attrString(r, "device"), "esxi.vmk.portgroup", attrString(r, "portgroup"),
			"esxi.vmk.ip", attrString(r, "ip"), "esxi.vmk.netmask", attrString(r, "netmask"), "esxi.vmk.mac", attrString(r, "mac"), "esxi.vmk.addressing", attrString(r, "addressing")})
	case "storage_adapter":
		metric("online", "agentless.esxi.hba.online", "1", []string{"esxi.hba.device", attrString(r, "device"), "esxi.hba.model", attrString(r, "model"),
			"esxi.hba.driver", attrString(r, "driver"), "esxi.hba.pci", attrString(r, "pci"), "esxi.hba.type", attrString(r, "hba_type"),
			"esxi.hba.status_text", attrString(r, "status"), "esxi.hba.wwn", attrString(r, "wwn")})
	case "scsi_lun":
		metric("ok", "agentless.esxi.lun.ok", "1", []string{"esxi.lun.canonical_name", attrString(r, "canonical_name"), "esxi.lun.display_name", attrString(r, "display_name"),
			"esxi.lun.vendor", attrString(r, "vendor"), "esxi.lun.model", attrString(r, "model"), "esxi.lun.type", attrString(r, "lun_type"),
			"esxi.lun.ssd", attrString(r, "ssd"), "esxi.lun.state", attrString(r, "state")})
	case "multipath":
		labels := []string{"esxi.multipath.lun", attrString(r, "lun"), "esxi.multipath.name", attrString(r, "name"), "esxi.multipath.policy", attrString(r, "policy")}
		metric("active_paths", "agentless.esxi.multipath.active_paths", "1", labels)
		metric("total_paths", "agentless.esxi.multipath.total_paths", "1", labels)
		for _, p := range attrMaps(r, "paths") {
			state := mapText(p, "state")
			m.gauge("agentless.esxi.path.active", "1", statusGauge(state, "active"), append(append([]string{}, labels...), "esxi.path.name", mapText(p, "name"),
				"esxi.path.adapter", mapText(p, "adapter"), "esxi.path.state_text", state, "esxi.path.transport", mapText(p, "transport"))...)
		}
	}
}
