package delivery

import (
	"math"
	"testing"
	"time"

	hm "github.com/Ceburu-Systems-Inc/ceburu-host-monitor"
	"github.com/Ceburu-Systems-Inc/ceburu-host-monitor/asset"
)

func esxiBatch(id string, at time.Time, records ...hm.Record) hm.Batch {
	b := legacyBatch(id, hm.Hypervisor, "esxi-1", at, records...)
	b.Target = hm.TargetIdentity{ID: "esxi-1", Class: asset.Hypervisor, Address: "10.0.0.7:443", OS: "esxi", Transport: "vsphere"}
	return b
}

func esxiRecords() []hm.Record {
	host := hm.Record{ID: "vsphere:HostSystem:ha-host", Attributes: map[string]any{"kind": "hypervisor_host", "name": "esx1.local", "hostname": "esx1", "domain": "local", "status": "green",
		"connection_state": "connected", "power_state": "poweredOn", "maintenance_mode": false, "reboot_required": true, "standalone": true,
		"product": "VMware ESXi 8.0.2 build-1", "version": "8.0.2", "build": "1", "api_version": "8.0.2.0", "license_product": "VMware ESX Server", "license_version": "8.0",
		"hardware_uuid": "hw-uuid", "vendor": "Dell Inc.", "model": "R650", "cpu_model": "Xeon", "boot_time": "2026-01-01T00:00:00Z"},
		Metrics: map[string]hm.Metric{"cpu.core_count": gauge(8, "count"), "cpu.socket_count": gauge(2, "count"), "cpu.thread_count": gauge(16, "count"), "cpu.frequency": gauge(2.5e9, "hertz"),
			"cpu.used": gauge(5e9, "hertz"), "memory.total": gauge(16*mib, "bytes"), "memory.used": gauge(4*mib, "bytes"), "uptime": gauge(3600, "seconds"),
			"memory.swap_used": gauge(2*mib, "By"), "disk.latency_max": gauge(7, "ms"), "disk.latency": gauge(3, "ms"), "disk.kernel_latency": gauge(1, "ms"),
			"net.received": gauge(100, "KiBy/s"), "net.transmitted": gauge(50, "KiBy/s")}}
	vm := hm.Record{ID: "vsphere:VirtualMachine:vm-1", Attributes: map[string]any{"kind": "virtual_machine", "name": "web", "state": "poweredOn", "uuid": "bios-1", "instance_uuid": "inst-1",
		"moref": "vm-1", "guest_os": "Ubuntu", "guest_ip": "10.1.1.1", "tools_status": "guestToolsRunning", "tools_version": "12352"},
		Metrics: map[string]hm.Metric{"cpu.configured_count": gauge(4, "count"), "memory.configured": gauge(8192*mib, "bytes"), "cpu.usage": gauge(25, "%"), "cpu.demand": gauge(500e6, "hertz"),
			"cpu.ready": gauge(200, "ms"), "memory.used": gauge(1024*mib, "bytes"), "memory.ballooned": gauge(64*mib, "bytes"), "memory.swapped": gauge(0, "bytes"),
			"net.received": gauge(10, "KiBy/s"), "net.transmitted": gauge(20, "KiBy/s"), "disk.latency_max": gauge(5, "ms"), "uptime": gauge(86400, "seconds"),
			"storage.committed": gauge(1000, "bytes"), "storage.uncommitted": gauge(500, "bytes"), "snapshot.count": gauge(1, "1")}}
	snap := hm.Record{ID: "vsphere:VirtualMachine:vm-1:snapshot:1", Attributes: map[string]any{"kind": "vm_snapshot", "vm_name": "web", "vm_instance_uuid": "inst-1", "vm_uuid": "bios-1", "vm_moref": "vm-1",
		"snapshot_id": "1", "snapshot_name": "before-upgrade", "snapshot_created_at": "2026-01-01T00:00:00Z", "snapshot_quiesced": true, "snapshot_is_current": true}, Metrics: map[string]hm.Metric{"present": gauge(1, "1")}}
	ds := hm.Record{ID: "vsphere:Datastore:datastore-1", Attributes: map[string]any{"kind": "datastore", "name": "ds1", "uuid": "ds-uuid", "storage_type": "VMFS", "accessible": true, "maintenance_mode": "normal"},
		Metrics: map[string]hm.Metric{"storage.capacity": gauge(1000, "bytes"), "storage.free": gauge(250, "bytes"), "storage.uncommitted": gauge(900, "bytes"), "vm_count": gauge(3, "count"),
			"latency.read": gauge(4, "ms"), "latency.write": gauge(6, "ms")}}
	nic := hm.Record{ID: "vsphere:HostSystem:ha-host:nic:vmnic0", Attributes: map[string]any{"kind": "physical_nic", "device": "vmnic0", "mac": "aa:bb", "driver": "ixgben", "pci": "0000:01", "duplex": "full"},
		Metrics: map[string]hm.Metric{"link_up": gauge(1, "1"), "speed": gauge(10000, "Mbit/s"), "net.received": gauge(30, "KiBy/s"), "net.transmitted": gauge(40, "KiBy/s"), "net.errors_rx": gauge(2, "{error}"), "net.errors_tx": gauge(0, "{error}")}}
	vsw := hm.Record{ID: "vsphere:HostSystem:ha-host:vswitch:vSwitch0", Attributes: map[string]any{"kind": "virtual_switch", "name": "vSwitch0", "uplinks": "key-vim.host.PhysicalNic-vmnic0"},
		Metrics: map[string]hm.Metric{"ports": gauge(128, "1"), "ports_available": gauge(100, "1"), "mtu": gauge(1500, "By")}}
	pg := hm.Record{ID: "vsphere:HostSystem:ha-host:portgroup:VM Network", Attributes: map[string]any{"kind": "port_group", "name": "VM Network", "vswitch": "vSwitch0"}, Metrics: map[string]hm.Metric{"vlan": gauge(0, "1")}}
	vmk := hm.Record{ID: "vsphere:HostSystem:ha-host:vmk:vmk0", Attributes: map[string]any{"kind": "vmkernel_adapter", "device": "vmk0", "portgroup": "Mgmt", "ip": "10.0.0.7", "netmask": "255.255.255.0", "addressing": "static", "mac": "cc"},
		Metrics: map[string]hm.Metric{"mtu": gauge(1500, "By")}}
	hba := hm.Record{ID: "vsphere:HostSystem:ha-host:hba:vmhba0", Attributes: map[string]any{"kind": "storage_adapter", "device": "vmhba0", "model": "PVSCSI", "driver": "pvscsi", "pci": "0:3", "hba_type": "HostParallelScsiHba", "status": "online"},
		Metrics: map[string]hm.Metric{"online": gauge(1, "1")}}
	lun := hm.Record{ID: "vsphere:HostSystem:ha-host:lun:naa.1", Attributes: map[string]any{"kind": "scsi_lun", "canonical_name": "naa.1", "display_name": "Disk", "vendor": "DELL", "model": "PERC", "lun_type": "disk", "ssd": true, "state": "ok"},
		Metrics: map[string]hm.Metric{"ok": gauge(1, "1")}}
	mp := hm.Record{ID: "vsphere:HostSystem:ha-host:multipath:naa.1", Attributes: map[string]any{"kind": "multipath", "lun": "naa.1", "name": "Disk", "policy": "VMW_PSP_FIXED",
		"paths": []any{map[string]any{"name": "vmhba0:C0:T0:L0", "adapter": "key-vim.host.ParallelScsiHba-vmhba0", "state": "active", "transport": "sas"}, map[string]any{"name": "vmhba1:C0:T0:L0", "adapter": "a", "state": "dead"}}},
		Metrics: map[string]hm.Metric{"active_paths": gauge(1, "1"), "total_paths": gauge(2, "1")}}
	return []hm.Record{host, vm, snap, ds, nic, vsw, pg, vmk, hba, lun, mp}
}

func TestLegacyESXiMetricsAndResource(t *testing.T) {
	at := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	points, res := legacyPoints(t, esxiBatch("e1", at, esxiRecords()...))
	vm := map[string]string{"esxi.vm.instance_uuid": "inst-1", "esxi.vm.name": "web", "esxi.vm.moref": "vm-1", "esxi.vm.uuid": "bios-1", "esxi.vm.guest_ip": "10.1.1.1", "esxi.vm.guest_os": "Ubuntu", "esxi.vm.power_state": "poweredOn"}
	ds := map[string]string{"esxi.datastore.name": "ds1", "esxi.datastore.uuid": "ds-uuid", "esxi.datastore.type": "VMFS", "esxi.datastore.maintenance_mode": "normal"}
	for _, c := range []struct {
		name   string
		labels map[string]string
		want   float64
	}{
		{"agentless.collection.success", nil, 1}, {"system.cpu.utilization", nil, 0.25}, {"system.memory.utilization", nil, 0.25}, {"system.uptime", nil, 3600},
		{"agentless.esxi.uptime", nil, 3600}, {"agentless.esxi.vm.count", nil, 1}, {"agentless.esxi.cpu.cores", nil, 8}, {"agentless.esxi.cpu.sockets", nil, 2}, {"agentless.esxi.cpu.threads", nil, 16},
		{"agentless.esxi.cpu.capacity", nil, 20000}, {"agentless.esxi.cpu.utilization", nil, 0.25}, {"agentless.esxi.memory.capacity", nil, 16}, {"agentless.esxi.reboot_required", nil, 1},
		{"agentless.esxi.overall_status", map[string]string{"agentless.esxi.overall_status_text": "green"}, 1}, {"agentless.esxi.system.standalone", nil, 1},
		{"agentless.esxi.host", map[string]string{"agentless.esxi.product": "VMware ESXi 8.0.2 build-1", "agentless.esxi.version": "8.0.2", "agentless.esxi.build": "1"}, 1},
		{"agentless.esxi.system.info", map[string]string{"esxi.system.api_version": "8.0.2.0", "esxi.system.license_product": "VMware ESX Server", "esxi.system.license_version": "8.0"}, 1},
		{"agentless.esxi.net.config", map[string]string{"esxi.net.hostname": "esx1"}, 1},
		{"agentless.esxi.perf.memory.swap_used", nil, 2}, {"agentless.esxi.perf.disk.latency_max", nil, 7}, {"agentless.esxi.perf.disk.latency", nil, 3}, {"agentless.esxi.perf.disk.kernel_latency", nil, 1},
		{"agentless.esxi.perf.net.received", nil, 100}, {"agentless.esxi.perf.net.transmitted", nil, 50},
		{"agentless.esxi.vm.power_state", vm, 1}, {"agentless.esxi.vm.vcpu", vm, 4}, {"agentless.esxi.vm.memory.configured", vm, 8192}, {"agentless.esxi.vm.cpu.usage", vm, 0.25},
		{"agentless.esxi.vm.cpu.demand", vm, 500}, {"agentless.esxi.vm.cpu.ready", vm, 200}, {"agentless.esxi.vm.memory.active", vm, 1024}, {"agentless.esxi.vm.memory.ballooned", vm, 64},
		{"agentless.esxi.vm.memory.swapped", vm, 0}, {"agentless.esxi.vm.net.received", vm, 10}, {"agentless.esxi.vm.net.transmitted", vm, 20}, {"agentless.esxi.vm.disk.latency_max", vm, 5},
		{"agentless.esxi.vm.uptime", vm, 86400}, {"agentless.esxi.vm.storage.committed", vm, 1000}, {"agentless.esxi.vm.storage.uncommitted", vm, 500}, {"agentless.esxi.vm.snapshot.count", vm, 1},
		{"agentless.esxi.vm.tools_running", map[string]string{"esxi.vm.instance_uuid": "inst-1", "esxi.vm.tools_status": "guestToolsRunning", "esxi.vm.tools_version": "12352"}, 1},
		{"agentless.esxi.vm.snapshot", map[string]string{"esxi.vm.instance_uuid": "inst-1", "esxi.vm.name": "web", "esxi.vm.snapshot.name": "before-upgrade", "esxi.vm.snapshot.id": "inst-1/1", "esxi.vm.snapshot.created_at": "2026-01-01T00:00:00Z", "esxi.vm.snapshot.is_current": "true"}, 1},
		{"agentless.esxi.datastore.capacity", ds, 1000}, {"agentless.esxi.datastore.used", ds, 750}, {"agentless.esxi.datastore.free", ds, 250}, {"agentless.esxi.datastore.utilization", ds, 0.75},
		{"agentless.esxi.datastore.accessible", ds, 1}, {"agentless.esxi.datastore.vm_count", ds, 3}, {"agentless.esxi.datastore.provisioned", ds, 1650}, {"agentless.esxi.datastore.overprovisioned", ds, 1.65},
		{"agentless.esxi.datastore.read_latency", ds, 4}, {"agentless.esxi.datastore.write_latency", ds, 6},
		{"agentless.esxi.nic.link_up", map[string]string{"esxi.nic.device": "vmnic0", "esxi.nic.mac": "aa:bb", "esxi.nic.driver": "ixgben", "esxi.nic.pci": "0000:01", "esxi.nic.duplex": "full"}, 1},
		{"agentless.esxi.nic.speed", map[string]string{"esxi.nic.device": "vmnic0"}, 10000}, {"agentless.esxi.nic.received", map[string]string{"esxi.nic.device": "vmnic0"}, 30},
		{"agentless.esxi.nic.transmitted", map[string]string{"esxi.nic.device": "vmnic0"}, 40}, {"agentless.esxi.nic.errors_rx", map[string]string{"esxi.nic.device": "vmnic0"}, 2},
		{"agentless.esxi.vswitch.ports", map[string]string{"esxi.vswitch.name": "vSwitch0", "esxi.vswitch.uplinks": "key-vim.host.PhysicalNic-vmnic0"}, 128},
		{"agentless.esxi.vswitch.ports_available", map[string]string{"esxi.vswitch.name": "vSwitch0"}, 100}, {"agentless.esxi.vswitch.mtu", map[string]string{"esxi.vswitch.name": "vSwitch0"}, 1500},
		{"agentless.esxi.portgroup.vlan", map[string]string{"esxi.portgroup.name": "VM Network", "esxi.portgroup.vswitch": "vSwitch0"}, 0},
		{"agentless.esxi.vmk.mtu", map[string]string{"esxi.vmk.device": "vmk0", "esxi.vmk.portgroup": "Mgmt", "esxi.vmk.ip": "10.0.0.7", "esxi.vmk.netmask": "255.255.255.0", "esxi.vmk.addressing": "static", "esxi.vmk.mac": "cc"}, 1500},
		{"agentless.esxi.hba.online", map[string]string{"esxi.hba.device": "vmhba0", "esxi.hba.model": "PVSCSI", "esxi.hba.driver": "pvscsi", "esxi.hba.pci": "0:3", "esxi.hba.type": "HostParallelScsiHba", "esxi.hba.status_text": "online"}, 1},
		{"agentless.esxi.lun.ok", map[string]string{"esxi.lun.canonical_name": "naa.1", "esxi.lun.display_name": "Disk", "esxi.lun.vendor": "DELL", "esxi.lun.model": "PERC", "esxi.lun.type": "disk", "esxi.lun.ssd": "true", "esxi.lun.state": "ok"}, 1},
		{"agentless.esxi.multipath.active_paths", map[string]string{"esxi.multipath.lun": "naa.1", "esxi.multipath.policy": "VMW_PSP_FIXED"}, 1},
		{"agentless.esxi.multipath.total_paths", map[string]string{"esxi.multipath.lun": "naa.1"}, 2},
		{"agentless.esxi.path.active", map[string]string{"esxi.multipath.lun": "naa.1", "esxi.path.name": "vmhba0:C0:T0:L0", "esxi.path.adapter": "key-vim.host.ParallelScsiHba-vmhba0", "esxi.path.state_text": "active", "esxi.path.transport": "sas"}, 1},
		{"agentless.esxi.path.active", map[string]string{"esxi.path.name": "vmhba1:C0:T0:L0", "esxi.path.state_text": "dead"}, 0},
	} {
		if got := one(t, points, c.name, c.labels); math.Abs(got-c.want) > 1e-9 {
			t.Errorf("%s %v = %v, want %v", c.name, c.labels, got, c.want)
		}
	}
	free := map[string]string{"state": "free"}
	if one(t, points, "system.memory.usage", free) != 12*mib {
		t.Error("memory free")
	}
	want := map[string]string{"host.name": "esx1", "os.name": "VMware ESXi 8.0.2 build-1", "os.version": "8.0.2", "agentless.machine.id": "hw-uuid", "host.ip": "10.0.0.7", "host.type": "Hypervisor",
		"os.type": "esxi", "device.manufacturer": "Dell Inc.", "device.model.name": "R650", "agentless.platform.type": "physical", "agentless.protocol": "vSphere", "agentless.monitoring.status": "monitoring"}
	for k, v := range want {
		if res[k] != v {
			t.Errorf("resource %s = %q, want %q", k, res[k], v)
		}
	}
	if len(points["ceburu.host.hypervisor.cpu.used"]) != 0 {
		t.Fatal("generic names leaked")
	}
}

func TestLegacyESXiSecondHostInventoryIsNotMixedIn(t *testing.T) {
	at := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	recs := esxiRecords()
	other := hm.Record{ID: "vsphere:HostSystem:host-2", Attributes: map[string]any{"kind": "hypervisor_host", "name": "other"}, Metrics: map[string]hm.Metric{"uptime": gauge(5, "seconds")}}
	otherNIC := hm.Record{ID: "vsphere:HostSystem:host-2:nic:vmnic9", Attributes: map[string]any{"kind": "physical_nic", "device": "vmnic9"}, Metrics: map[string]hm.Metric{"link_up": gauge(1, "1")}}
	points, _ := legacyPoints(t, esxiBatch("e2", at, append(recs, other, otherNIC)...))
	if one(t, points, "agentless.esxi.uptime", nil) != 3600 || len(points["agentless.esxi.nic.link_up"]) != 1 {
		t.Fatalf("second host leaked: %v", points["agentless.esxi.uptime"])
	}
}

func TestLegacyESXiFailedBatchMarksHostFailed(t *testing.T) {
	b := esxiBatch("e3", time.Date(2026, 1, 2, 3, 0, 0, 0, time.UTC))
	b.Health = hm.Health{Status: "failed", Code: "permission_denied"}
	points, res := legacyPoints(t, b)
	if len(points) != 1 || one(t, points, "agentless.collection.success", nil) != 0 || res["agentless.monitoring.status"] != "failed" || res["agentless.protocol"] != "" {
		t.Fatalf("points %v resource %v", points, res)
	}
}

func TestNonVSphereHypervisorKeepsGenericMetrics(t *testing.T) {
	b := legacyBatch("h1", hm.Hypervisor, "kvm-host", time.Date(2026, 1, 2, 3, 0, 0, 0, time.UTC), hm.Record{ID: "libvirt:host", Metrics: map[string]hm.Metric{"cpu.logical_count": gauge(8, "count")}})
	o, err := newOTLPBatch(b)
	if err != nil || len(o.points) != 1 || o.points[0].Name != "ceburu.host.hypervisor.cpu.logical_count" {
		t.Fatalf("%v %v", o.points, err)
	}
}

func TestESXiPerfHealthConfigAndGenericSeries(t *testing.T) {
	recs := esxiRecords()
	host, vm, ds := recs[0], recs[1], recs[3]
	for k, v := range map[string]any{"perf_sample_count": 9, "perf_window_seconds": 180, "perf_interval_seconds": 20, "os_type": "vmnix-x86", "timezone": "UTC",
		"ntp_servers": "ntp1,ntp2", "ntp_configured": true, "ntp_running": true, "firewall_incoming_blocked": true, "firewall_outgoing_blocked": false,
		"gateway": "10.0.0.1", "dns_servers": "10.0.0.2", "search_domains": "lab", "health_collected": true, "bios_version": "1.2", "system_vendor": "Dell Inc.", "system_serial": "SN1",
		"services":   []any{map[string]any{"key": "ntpd", "label": "NTP Daemon", "policy": "on", "required": false, "running": true}},
		"core_usage": []any{map[string]any{"core": "0", "usage": 0.5}, map[string]any{"core": "1", "usage": 0.25}},
		"sensors":    []any{map[string]any{"name": "Fan 1", "type": "fan", "unit": "RPM", "health": "green", "reading": 4200.0}},
		"components": []any{map[string]any{"group": "memory", "name": "DIMM A1", "status": "red"}}} {
		host.Attributes[k] = v
	}
	for k, v := range map[string]hm.Metric{"perf.memory.consumed": gauge(3*mib, "By"), "perf.memory.state": gauge(1, "1"), "perf.disk.read": gauge(4, "KiBy/s"),
		"perf.disk.write": gauge(6, "KiBy/s"), "perf.disk.read_iops": gauge(2, "1/s"), "perf.disk.write_iops": gauge(3, "1/s"), "perf.cpu.costop": gauge(5, "ms"), "perf.power": gauge(250, "W")} {
		host.Metrics[k] = v
	}
	for k, v := range map[string]hm.Metric{"cpu.costop": gauge(7, "ms"), "memory.consumed": gauge(512*mib, "By"), "memory.shared": gauge(16*mib, "By"), "disk.read": gauge(8, "KiBy/s"),
		"disk.write": gauge(9, "KiBy/s"), "net.dropped_rx": gauge(1, "1"), "net.dropped_tx": gauge(2, "1")} {
		vm.Metrics[k] = v
	}
	ds.Attributes["shared"] = false
	shared := hm.Record{ID: "vsphere:Datastore:datastore-2", Attributes: map[string]any{"kind": "datastore", "name": "san", "shared": true},
		Metrics: map[string]hm.Metric{"storage.capacity": gauge(5000, "bytes"), "storage.free": gauge(1000, "bytes")}}
	points, res := legacyPoints(t, esxiBatch("e4", time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC), append(recs, shared)...))
	window := map[string]string{"esxi.perf.sample_count": "9", "esxi.perf.window_seconds": "180", "esxi.perf.interval_seconds": "20"}
	vmKey := map[string]string{"esxi.vm.instance_uuid": "inst-1"}
	for _, c := range []struct {
		name   string
		labels map[string]string
		want   float64
	}{
		{"agentless.esxi.perf.memory.consumed", nil, 3}, {"agentless.esxi.perf.disk.latency", nil, 3}, {"agentless.esxi.perf.cpu.costop", nil, 5},
		{"agentless.esxi.perf.memory.state", map[string]string{"agentless.esxi.perf.memory.state_text": "soft"}, 1}, {"agentless.esxi.perf.power", nil, 250},
		{"agentless.esxi.perf.net.bytes_rx", nil, 100 * 1024 * 180}, {"agentless.esxi.perf.net.bytes_tx", nil, 50 * 1024 * 180},
		{"agentless.esxi.cpu.core.usage", map[string]string{"esxi.cpu.core": "1"}, 0.25},
		{"agentless.esxi.ntp.configured", nil, 1}, {"agentless.esxi.ntp.running", nil, 1},
		{"agentless.esxi.firewall.incoming_blocked", nil, 1}, {"agentless.esxi.firewall.outgoing_blocked", nil, 0},
		{"agentless.esxi.system.info", map[string]string{"esxi.system.uuid": "hw-uuid"}, 1},
		{"agentless.esxi.service.running", map[string]string{"esxi.service.key": "ntpd", "esxi.service.label": "NTP Daemon", "esxi.service.policy": "on", "esxi.service.required": "false"}, 1},
		{"agentless.esxi.net.config", map[string]string{"esxi.net.hostname": "esx1", "esxi.net.domain": "local"}, 1},
		{"agentless.esxi.sensor.supported", nil, 1},
		{"agentless.esxi.sensor.reading", map[string]string{"esxi.sensor.name": "Fan 1", "esxi.sensor.type": "fan", "esxi.sensor.unit": "RPM"}, 4200},
		{"agentless.esxi.sensor.health", map[string]string{"esxi.sensor.name": "Fan 1", "esxi.sensor.health_text": "green"}, 1},
		{"agentless.esxi.component.health", map[string]string{"esxi.component.group": "memory", "esxi.component.name": "DIMM A1", "esxi.component.status_text": "red"}, 0},
		{"agentless.esxi.hardware.info", map[string]string{"esxi.bios.version": "1.2", "esxi.system.serial": "SN1"}, 1},
		{"agentless.esxi.vm.cpu.costop", vmKey, 7}, {"agentless.esxi.vm.memory.consumed", vmKey, 512}, {"agentless.esxi.vm.memory.shared", vmKey, 16},
		{"agentless.esxi.vm.disk.read", vmKey, 8}, {"agentless.esxi.vm.disk.write", vmKey, 9}, {"agentless.esxi.vm.net.dropped_rx", vmKey, 1}, {"agentless.esxi.vm.net.dropped_tx", vmKey, 2},
		{"agentless.esxi.datastore.count", nil, 2},
		{"system.filesystem.usage", map[string]string{"mountpoint": "ds1", "state": "used"}, 750},
		{"system.disk.io", map[string]string{"device": "host", "direction": "write"}, 6144}, {"agentless.disk.iops", map[string]string{"device": "host"}, 5},
		{"agentless.network.throughput.total_kibps", nil, 150},
	} {
		if got := one(t, points, c.name, c.labels); math.Abs(got-c.want) > 1e-9 {
			t.Errorf("%s %v = %v, want %v", c.name, c.labels, got, c.want)
		}
	}
	for _, p := range points["system.filesystem.usage"] {
		if p.labels["mountpoint"] == "san" {
			t.Fatal("a shared datastore was counted as a host filesystem")
		}
	}
	if res["device.serial.number"] != "SN1" || res["agentless.esxi.collection_path"] != "" || res["agentless.esxi.vcenter"] != "" {
		t.Fatalf("resource %v", res)
	}
	// A standalone host keeps the labels it has always had; one a vCenter reports gets the fuller set.
	standalone := map[string][]string{"agentless.esxi.perf.memory.consumed": {"esxi.perf.window_seconds"}, "agentless.esxi.system.info": {"esxi.system.os_type"},
		"agentless.esxi.net.config": {"esxi.net.gateway"}}
	for name, labels := range standalone {
		for _, label := range labels {
			if _, ok := points[name][0].labels[label]; ok {
				t.Errorf("standalone %s carries %s", name, label)
			}
		}
	}
	host.Attributes["owner"] = "vcenter"
	points, _ = legacyPoints(t, esxiBatch("e5", time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC), append(recs, shared)...))
	for name, labels := range map[string]map[string]string{"agentless.esxi.perf.memory.consumed": window, "agentless.esxi.perf.power": window,
		"agentless.esxi.system.info": {"esxi.system.os_type": "vmnix-x86", "esxi.system.timezone": "UTC", "esxi.system.ntp_servers": "ntp1,ntp2"},
		"agentless.esxi.net.config":  {"esxi.net.gateway": "10.0.0.1", "esxi.net.dns_servers": "10.0.0.2", "esxi.net.search_domains": "lab"}} {
		one(t, points, name, labels)
	}
}
