package delivery

import (
	"encoding/json"
	"net"
	"sort"
	"strings"

	hm "github.com/Ceburu-Systems-Inc/ceburu-host-monitor"
)

const mib = 1 << 20

// isVSphere is true for the batches that carry ESXi/vCenter inventory; libvirt and Hyper-V batches
// have no legacy vocabulary and keep the generic names.
func isVSphere(b hm.Batch) bool {
	return b.Group == hm.Hypervisor && b.Target.Transport == "vsphere"
}

// primaryGroup is the group whose failure means the whole host failed: system everywhere, and the
// hypervisor group on a vSphere target, which has no system group.
func primaryGroup(b hm.Batch) bool {
	return b.Group == hm.System || isVSphere(b)
}

// vsphereHost reduces the configured endpoint (host, host:port or an https URL) to its host.
func vsphereHost(address string) string {
	address = strings.TrimPrefix(address, "https://")
	if i := strings.IndexByte(address, '/'); i >= 0 {
		address = address[:i]
	}
	if host, _, err := net.SplitHostPort(address); err == nil {
		return host
	}
	return address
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
// series every host carries). A vCenter target lists several hosts; host-level series and host
// inventory come from the first one by ID, while VMs, datastores and snapshots cover everything.
func (m *mapper) hypervisor() {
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
		"device.manufacturer": attrString(r, "vendor"), "device.model.name": attrString(r, "model"), "agentless.platform.type": "physical",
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
	m.gauge("agentless.esxi.system.info", "1", 1, "esxi.system.api_version", attrString(r, "api_version"),
		"esxi.system.uuid", attrString(r, "hardware_uuid"), "esxi.system.managed_by", attrString(r, "managed_by"),
		"esxi.system.license_product", attrString(r, "license_product"), "esxi.system.license_version", attrString(r, "license_version"))
	if name := attrString(r, "hostname"); name != "" {
		m.gauge("agentless.esxi.net.config", "1", 1, "esxi.net.hostname", name, "esxi.net.domain", attrString(r, "domain"))
	}
	if v, ok := val(r, "memory.swap_used"); ok {
		m.gauge("agentless.esxi.perf.memory.swap_used", "MBy", v/mib)
	}
	for _, p := range []struct{ name, metric, unit string }{
		{"disk.latency_max", "agentless.esxi.perf.disk.latency_max", "ms"}, {"disk.latency", "agentless.esxi.perf.disk.latency", "ms"},
		{"disk.kernel_latency", "agentless.esxi.perf.disk.kernel_latency", "ms"},
		{"net.received", "agentless.esxi.perf.net.received", "KiBy/s"}, {"net.transmitted", "agentless.esxi.perf.net.transmitted", "KiBy/s"},
	} {
		if v, ok := val(r, p.name); ok {
			m.gauge(p.metric, p.unit, v)
		}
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
	emit("agentless.esxi.vm.memory.active", "MBy", "memory.used", 1/float64(mib))
	emit("agentless.esxi.vm.memory.ballooned", "MBy", "memory.ballooned", 1/float64(mib))
	emit("agentless.esxi.vm.memory.swapped", "MBy", "memory.swapped", 1/float64(mib))
	emit("agentless.esxi.vm.net.received", "KiBy/s", "net.received", 1)
	emit("agentless.esxi.vm.net.transmitted", "KiBy/s", "net.transmitted", 1)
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
	m.gauge("agentless.esxi.vm.snapshot", "1", 1, append(labels, "esxi.vm.snapshot.name", attrString(r, "snapshot_name"), "esxi.vm.snapshot.id", id,
		"esxi.vm.snapshot.description", attrString(r, "snapshot_description"), "esxi.vm.snapshot.created_at", attrString(r, "snapshot_created_at"),
		"esxi.vm.snapshot.state", attrString(r, "snapshot_state"), "esxi.vm.snapshot.quiesced", attrString(r, "snapshot_quiesced"),
		"esxi.vm.snapshot.is_current", attrString(r, "snapshot_is_current"))...)
}

func (m *mapper) esxiDatastore(r hm.Record) {
	labels := []string{"esxi.datastore.name", attrString(r, "name"), "esxi.datastore.uuid", attrString(r, "uuid"), "esxi.datastore.type", attrString(r, "storage_type"),
		"esxi.datastore.maintenance_mode", attrString(r, "maintenance_mode")}
	m.gauge("agentless.esxi.datastore.accessible", "1", statusGauge(attrString(r, "accessible"), "true"), labels...)
	if v, ok := val(r, "vm_count"); ok {
		m.gauge("agentless.esxi.datastore.vm_count", "1", v, labels...)
	}
	if v, ok := val(r, "latency.read"); ok {
		m.gauge("agentless.esxi.datastore.read_latency", "ms", v, labels...)
	}
	if v, ok := val(r, "latency.write"); ok {
		m.gauge("agentless.esxi.datastore.write_latency", "ms", v, labels...)
	}
	capacity, hasCap := val(r, "storage.capacity")
	free, hasFree := val(r, "storage.free")
	if !hasCap || !hasFree {
		return
	}
	used := max(capacity-free, 0)
	m.gauge("agentless.esxi.datastore.capacity", "By", capacity, labels...)
	m.gauge("agentless.esxi.datastore.used", "By", used, labels...)
	m.gauge("agentless.esxi.datastore.free", "By", free, labels...)
	m.gauge("agentless.esxi.datastore.utilization", "1", ratio(used, capacity), labels...)
	if uncommitted, ok := val(r, "storage.uncommitted"); ok {
		m.gauge("agentless.esxi.datastore.provisioned", "By", used+uncommitted, labels...)
		m.gauge("agentless.esxi.datastore.overprovisioned", "1", ratio(used+uncommitted, capacity), labels...)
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
