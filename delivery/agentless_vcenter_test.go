package delivery

import (
	"math"
	"testing"
	"time"

	hm "github.com/Ceburu-Systems-Inc/ceburu-host-monitor"
	"github.com/Ceburu-Systems-Inc/ceburu-host-monitor/asset"
)

func vcenterRecords() []hm.Record {
	rec := func(id, kind string, attrs map[string]any, metrics map[string]hm.Metric) hm.Record {
		attrs["kind"] = kind
		if metrics == nil {
			metrics = map[string]hm.Metric{}
		}
		return hm.Record{ID: id, Attributes: attrs, Metrics: metrics}
	}
	host := func(moref, name, owner, collection, state string) hm.Record {
		return rec("vsphere:HostSystem:"+moref, "hypervisor_host", map[string]any{"moref": moref, "name": name, "owner": owner, "collection": collection, "connection_state": state,
			"datacenter": "DC0", "cluster": "C0", "cluster_moref": "domain-c1", "ip_addresses": []string{"10.0.1." + moref[len(moref)-1:]}, "status": "green", "version": "8.0.2", "build": "1"},
			map[string]hm.Metric{"cpu.used": gauge(1e9, "hertz"), "uptime": gauge(60, "seconds")})
	}
	return []hm.Record{
		rec("vsphere:vcenter", "vcenter", map[string]any{"name": "VMware vCenter Server", "hostname": "vcsa.lab.test", "version": "8.0.3", "os_type": "linux-x64", "api_type": "VirtualCenter", "instance_uuid": "vc-uuid"},
			map[string]hm.Metric{"host.count": gauge(4, "1"), "cpu.capacity": gauge(1000, "MHz"), "cpu.used": gauge(250, "MHz"), "storage.capacity": gauge(100, "By"), "storage.free": gauge(25, "By"),
				"alarm.count": gauge(1, "1")}),
		host("host-1", "esx1.lab", "vcenter", "success", "connected"),
		host("host-2", "esx2.lab", "vcenter", "excluded", "connected"),
		host("host-3", "esx3.lab", "vcenter", "skipped_not_connected", "disconnected"),
		rec("vsphere:VirtualMachine:vm-1", "virtual_machine", map[string]any{"moref": "vm-1", "name": "web", "host": "host-1", "instance_uuid": "inst-1", "guest_ip": "10.0.2.1", "guest_ips": []string{"10.0.2.1"}, "guest_target": true, "state": "poweredOn"},
			map[string]hm.Metric{"cpu.usage": gauge(25, "%")}),
		rec("vsphere:alarm:alarm-1.host-1", "alarm", map[string]any{"key": "alarm-1.host-1", "name": "Host CPU", "severity": "red", "entity_moref": "host-1"}, map[string]hm.Metric{"active": gauge(1, "1")}),
		rec("vsphere:appliance", "appliance", map[string]any{"mac": "00:50:56:aa:bb:cc"}, map[string]hm.Metric{"cpu_percent": gauge(20, "percent"), "uptime": gauge(3600, "s"),
			"memory_total": gauge(1000, "bytes"), "memory_used": gauge(250, "bytes"), "memory_used_percent": gauge(25, "percent"), "disk.read": gauge(2, "KiBy/s"), "disk.write": gauge(3, "KiBy/s"),
			"disk.read_iops": gauge(4, "1/s"), "disk.write_iops": gauge(5, "1/s")}),
		rec("vsphere:service:vpxd", "appliance_service", map[string]any{"name": "vpxd", "state": "STARTED", "startup_type": "AUTOMATIC", "health": "HEALTHY"}, map[string]hm.Metric{"up": gauge(1, "1")}),
		rec("vsphere:service:vsphere-ui", "appliance_service", map[string]any{"name": "vsphere-ui", "state": "STOPPED", "startup_type": "AUTOMATIC"}, map[string]hm.Metric{"up": gauge(0, "1")}),
		rec("vsphere:filesystem:root", "appliance_filesystem", map[string]any{"mountpoint": "/"}, map[string]hm.Metric{"total": gauge(100, "bytes"), "used": gauge(40, "bytes"), "free": gauge(60, "bytes")}),
		rec("vsphere:nic:eth0", "appliance_nic", map[string]any{"name": "eth0"}, map[string]hm.Metric{"rx_bytes": gauge(10, "KiBy/s"), "tx_bytes": gauge(5, "KiBy/s")}),
	}
}

func TestVCenterResourceAndManagedHosts(t *testing.T) {
	at := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	b := legacyBatch("v1", hm.Hypervisor, "vc-test", at, vcenterRecords()...)
	b.Target = hm.TargetIdentity{ID: "vc-test", Class: asset.VirtualizationManager, Address: "10.0.0.9", OS: "esxi", Transport: "vsphere"}
	points, res := legacyPoints(t, b)
	for k, v := range map[string]string{"host.name": "vcsa.lab.test", "host.type": "Virtualization Manager", "os.name": "VMware vCenter", "os.version": "8.0.3", "os.type": "linux",
		"agentless.vcenter.instance_uuid": "vc-uuid", "host.mac": "00:50:56:aa:bb:cc", "host.ip": "10.0.0.9"} {
		if res[k] != v {
			t.Errorf("resource %s = %q, want %q", k, res[k], v)
		}
	}
	for _, c := range []struct {
		name   string
		labels map[string]string
		want   float64
	}{
		{"agentless.vcenter.host.count", nil, 4}, {"agentless.vcenter.cpu.available", nil, 750}, {"agentless.vcenter.cpu.utilization", nil, 0.25},
		{"agentless.vcenter.storage.used", nil, 75}, {"agentless.vcenter.storage.utilization", nil, 0.75},
		{"agentless.vcenter.host.connection_state", map[string]string{"vcenter.host.name": "esx3.lab", "vcenter.host.connection_state_text": "disconnected"}, 0},
		{"agentless.vcenter.alarm.active", map[string]string{"vcenter.alarm.name": "Host CPU", "vcenter.alarm.severity": "red"}, 1},
		{"system.cpu.utilization", nil, 0.2}, {"system.uptime", nil, 3600}, {"system.memory.utilization", nil, 0.25},
		{"system.memory.usage", map[string]string{"state": "free"}, 750},
		{"system.filesystem.usage", map[string]string{"state": "used", "mountpoint": "/"}, 40},
		{"system.disk.io", map[string]string{"device": "virtual_disks", "direction": "write"}, 3072},
		{"agentless.disk.iops", map[string]string{"device": "virtual_disks"}, 9},
		{"agentless.network.interface.received_kibs", map[string]string{"agentless.network.interface.name": "eth0"}, 80},
		{"agentless.network.throughput.total_kibps", nil, 15},
		{"agentless.service.up", map[string]string{"service.name": "vpxd", "service.class_id": "service.vpxd", "vcenter.service.health": "HEALTHY"}, 1},
		{"agentless.service.up", map[string]string{"service.name": "vsphere-ui", "service.state": "STOPPED"}, 0},
		{"agentless.service.count", nil, 2}, {"agentless.service.failed_count", nil, 1},
	} {
		if got := one(t, points, c.name, c.labels); math.Abs(got-c.want) > 1e-9 {
			t.Errorf("%s %v = %v, want %v", c.name, c.labels, got, c.want)
		}
	}
	if len(points["agentless.esxi.vm.cpu.usage"]) != 0 {
		t.Fatal("a managed host's VM series reached the vCenter resource")
	}

	o, err := newOTLPBatch(b)
	if err != nil {
		t.Fatal(err)
	}
	managed := map[string]map[string]string{}
	vmSeries := map[string]int{}
	for _, m := range o.managed {
		attrs := map[string]string{}
		for _, kv := range m.res.Attributes {
			attrs[kv.Key] = kv.Value.GetStringValue()
		}
		managed[attrs["agentless.esxi.vcenter_host_moref"]] = attrs
		for _, p := range m.points {
			if p.Name == "agentless.esxi.vm.cpu.usage" {
				vmSeries[attrs["agentless.esxi.vcenter_host_moref"]]++
			}
		}
	}
	if len(managed) != 3 {
		t.Fatalf("managed resources %v", managed)
	}
	if h := managed["host-1"]; h["host.name"] != "esx1.lab" || h["agentless.esxi.vcenter"] != "10.0.0.9" || h["agentless.esxi.collection_path"] != "vcenter" ||
		h["agentless.esxi.cluster"] != "C0" || h["host.type"] != "Hypervisor" || h["host.id"] != "" || vmSeries["host-1"] != 1 {
		t.Fatalf("managed host %v, vm series %v", h, vmSeries)
	}
	if managed["host-2"]["agentless.monitoring.status"] != "ignored" || managed["host-3"]["agentless.monitoring.status"] != "non-monitoring" {
		t.Fatalf("excluded %v, not connected %v", managed["host-2"], managed["host-3"])
	}

	guest := legacyBatch("g1", hm.System, "10.0.2.1", at)
	guest.Target.Address = "10.0.2.1"
	_, guestRes := legacyPoints(t, guest)
	if guestRes["agentless.esxi.vm.instance_uuid"] != "inst-1" || guestRes["agentless.esxi.vm.vcenter_instance_uuid"] != "vc-uuid" || guestRes["agentless.esxi.vm.host_moref"] != "host-1" {
		t.Fatalf("guest resource %v", guestRes)
	}
	// A host its own target collects carries no vCenter link, even when it shares a managed host's name.
	direct := esxiBatch("d1", at, esxiRecords()...)
	direct.Target.Address = "esx1.lab"
	_, directRes := legacyPoints(t, direct)
	if directRes["agentless.esxi.collection_path"] != "" || directRes["agentless.esxi.vcenter_host_moref"] != "" {
		t.Fatalf("direct ESXi resource %v", directRes)
	}
}

func TestVCenterApplianceSSHSeries(t *testing.T) {
	recs := vcenterRecords()
	for i := range recs {
		switch recs[i].ID {
		case "vsphere:appliance":
			for k, v := range map[string]any{"kernel_version": "5.10.0", "logged_in_users": []string{"root"}, "usage_per_core": []any{map[string]any{"cpu": "0", "usage": 40.0}}} {
				recs[i].Attributes[k] = v
			}
			recs[i].Metrics["errors_per_min_receive"] = gauge(3, "1")
			recs[i].Metrics["load_1"], recs[i].Metrics["cpu_cores"] = gauge(1.5, "1"), gauge(4, "1")
		case "vsphere:service:vpxd":
			for k, v := range map[string]any{"pid": 1234, "account": "vpxd", "display_name": "VMware vCenter Server"} {
				recs[i].Attributes[k] = v
			}
			recs[i].Metrics["restart_window_hours"], recs[i].Metrics["failure_frequency"] = gauge(48, "h"), gauge(1, "1/d")
			recs[i].Metrics["cpu_percent"], recs[i].Metrics["memory_bytes"] = gauge(12, "%"), gauge(2048, "By")
		}
	}
	recs = append(recs,
		hm.Record{ID: "vsphere:appliance:process:1234", Attributes: map[string]any{"kind": "appliance_process", "pid": 1234, "parent_pid": 1, "name": "vpxd", "state": "S", "command_line": "/usr/sbin/vpxd"},
			Metrics: map[string]hm.Metric{"cpu_percent": gauge(12, "percent"), "memory_bytes": gauge(2048, "bytes"), "memory_percent": gauge(5, "percent"), "threads": gauge(30, "1"),
				"read_bytes_per_sec": gauge(10, "By/s"), "write_bytes_per_sec": gauge(20, "By/s")}},
		hm.Record{ID: "vsphere:appliance:process:99", Attributes: map[string]any{"kind": "appliance_process", "pid": 99, "parent_pid": 1, "name": "kworker", "state": "S"},
			Metrics: map[string]hm.Metric{"memory_bytes": gauge(0, "bytes"), "memory_percent": gauge(3, "percent")}},
		hm.Record{ID: "vsphere:appliance:process:98", Attributes: map[string]any{"kind": "appliance_process", "pid": 98, "parent_pid": 1, "name": "idle", "state": "S"},
			Metrics: map[string]hm.Metric{"memory_bytes": gauge(512, "bytes"), "memory_percent": gauge(0, "percent")}},
		hm.Record{ID: "vsphere:appliance:disk:sda", Attributes: map[string]any{"kind": "appliance_disk", "name": "sda", "utilization_only": true}, Metrics: map[string]hm.Metric{"io_utilization": gauge(35, "percent")}},
		hm.Record{ID: "vsphere:appliance:interface:eth0", Attributes: map[string]any{"kind": "appliance_interface", "name": "eth0", "mac": "00:50:56:aa:bb:cc", "ipv4": "10.0.0.9", "counters_only": true},
			Metrics: map[string]hm.Metric{"in_octets": gauge(1000, "By"), "out_octets": gauge(500, "By"), "in_errors": gauge(2, "1"), "out_errors": gauge(0, "1"),
				"in_errors_per_min": gauge(3, "1"), "out_errors_per_min": gauge(0, "1")}})
	b := legacyBatch("v2", hm.Hypervisor, "vc-ssh", time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC), recs...)
	b.Target = hm.TargetIdentity{ID: "vc-ssh", Class: asset.VirtualizationManager, Address: "10.0.0.9", OS: "esxi", Transport: "vsphere"}
	points, res := legacyPoints(t, b)
	if res["os.kernel.version"] != "5.10.0" || res["agentless.logged_in_users"] != "root" {
		t.Fatalf("resource %v", res)
	}
	vpxd := map[string]string{"service.name": "vpxd", "service.pid": "1234", "service.account": "vpxd", "service.display_name": "VMware vCenter Server"}
	eth0 := map[string]string{"agentless.network.interface.name": "eth0", "agentless.network.interface.ipv4": "10.0.0.9"}
	proc := map[string]string{"process.pid": "1234", "process.ppid": "1", "process.command": "vpxd", "process.command_line": "/usr/sbin/vpxd"}
	for _, c := range []struct {
		name   string
		labels map[string]string
		want   float64
	}{
		{"agentless.service.up", vpxd, 1}, {"agentless.service.failure_frequency", vpxd, 1},
		{"agentless.service.cpu.utilization", vpxd, 12}, {"agentless.service.memory.usage", vpxd, 2048},
		{"system.cpu.load_average.1m", nil, 1.5}, {"agentless.cpu.cores", nil, 4}, {"agentless.cpu.usage_per_core", map[string]string{"cpu": "0"}, 0.4},
		{"system.disk.io_utilization", map[string]string{"device": "sda"}, 0.35},
		{"system.network.io", map[string]string{"device": "eth0", "direction": "receive"}, 1000}, {"system.network.errors", map[string]string{"device": "eth0", "direction": "receive"}, 2},
		{"agentless.network.interface.received_errors_per_min", eth0, 3}, {"agentless.network.errors_per_min.summary", map[string]string{"direction": "receive"}, 3},
		{"process.cpu.utilization", proc, 0.12}, {"process.memory.usage", proc, 2048}, {"process.memory.utilization", proc, 0.05}, {"process.threads", proc, 30},
		{"agentless.process.info", map[string]string{"process.pid": "1234", "process.count": "1"}, 1},
		{"agentless.network.interface.received_kibs", map[string]string{"agentless.network.interface.name": "eth0"}, 80},
	} {
		if got := one(t, points, c.name, c.labels); math.Abs(got-c.want) > 1e-9 {
			t.Errorf("%s %v = %v, want %v", c.name, c.labels, got, c.want)
		}
	}
	if got := one(t, points, "process.memory.utilization", map[string]string{"process.pid": "99"}); math.Abs(got-0.03) > 1e-9 {
		t.Errorf("utilization without resident bytes = %v", got)
	}
	for _, c := range []struct{ name, pid string }{{"process.memory.usage", "99"}, {"process.memory.utilization", "98"}} {
		for _, p := range points[c.name] {
			if p.labels["process.pid"] == c.pid {
				t.Errorf("%s sent for pid %s at zero", c.name, c.pid)
			}
		}
	}
	for _, p := range points["system.disk.io"] {
		if p.labels["device"] == "sda" {
			t.Fatal("SSH disk throughput was sent although the API reported disk I/O")
		}
	}
	if len(points["agentless.service.failure_frequency"]) != 1 {
		t.Fatalf("failure frequency without a restart window: %v", points["agentless.service.failure_frequency"])
	}
}

func TestVCenterHostNameSkipsUnusableNames(t *testing.T) {
	for _, c := range []struct{ appliance, label, want string }{
		{"vcsa.lab.test", "other", "vcsa.lab.test"},
		{"localhost", "vcsa.corp", "vcsa.corp"},
		{"localhost.localdomain", "localhost", "10.0.0.9"},
		{"", "10.0.0.9", "10.0.0.9"},
	} {
		recs := vcenterRecords()
		recs[0].Attributes["hostname"] = c.appliance
		b := legacyBatch("v1", hm.Hypervisor, "vc-names", time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC), recs...)
		b.Target = hm.TargetIdentity{ID: "vc-names", Class: asset.VirtualizationManager, Address: "10.0.0.9:443", OS: "esxi", Transport: "vsphere", Labels: map[string]string{"hostname": c.label}}
		if _, res := legacyPoints(t, b); res["host.name"] != c.want {
			t.Errorf("appliance %q, label %q: host.name = %q, want %q", c.appliance, c.label, res["host.name"], c.want)
		}
	}
}

func TestLocalVCenterApplianceIsOneResource(t *testing.T) {
	at := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	center := hm.TargetIdentity{ID: "vcsa.local", Class: asset.VirtualizationManager, Address: "vcsa.local", OS: "esxi", Transport: "vsphere", Resource: "vcsa.local"}
	machine := hm.TargetIdentity{ID: "local", Class: asset.VirtualizationManager, Address: "vcsa.local", OS: "linux", Transport: "local", Resource: "vcsa.local"}
	system := func(id string, at time.Time) hm.Batch {
		b := legacyBatch(id, hm.System, "local", at, hm.Record{ID: "host", Attributes: map[string]any{"hostname": "localhost", "os_name": "VMware Photon OS", "host_id": "machine-1"},
			Metrics: map[string]hm.Metric{"cpu_percent": gauge(30, "%"), "memory_total": gauge(1000, "By"), "memory_used": gauge(500, "By")}})
		b.Target = machine
		return b
	}
	resource := func(res map[string]string, want map[string]string) {
		t.Helper()
		for k, v := range want {
			if res[k] != v {
				t.Errorf("resource %s = %q, want %q", k, res[k], v)
			}
		}
	}
	shared := map[string]string{"host.id": "vcsa.local", "host.ip": "vcsa.local", "host.type": "Virtualization Manager", "ceburu.transport": "vsphere", "agentless.protocol": "vSphere",
		"agentless.machine.id": "machine-1", "agentless.monitoring.status": "monitoring"}

	points, res := legacyPoints(t, system("s1", at))
	resource(res, shared)
	resource(res, map[string]string{"host.name": "vcsa.local"})
	if one(t, points, "system.cpu.utilization", nil) != 0.3 {
		t.Error("the appliance's own CPU is not sent")
	}

	b := legacyBatch("v1", hm.Hypervisor, "vcsa.local", at, vcenterRecords()...)
	b.Target = center
	points, res = legacyPoints(t, b)
	resource(res, shared)
	resource(res, map[string]string{"host.name": "vcsa.lab.test", "os.name": "VMware vCenter", "agentless.vcenter.instance_uuid": "vc-uuid"})
	for _, name := range []string{"system.cpu.utilization", "system.memory.usage", "system.disk.io", "agentless.network.throughput.total_kibps", "agentless.service.count", "agentless.service.up"} {
		if len(points[name]) > 0 {
			t.Errorf("%s is sent by both the vCenter and the appliance's own groups", name)
		}
	}
	if len(points["agentless.vcenter.host.count"]) != 1 {
		t.Error("the vCenter's own series are missing")
	}

	vmon := legacyBatch("m1", hm.Hypervisor, "local", at, hm.Record{ID: "vsphere:service:vpxd", Attributes: map[string]any{"kind": "appliance_service", "name": "vpxd",
		"state": "STARTED", "startup_type": "AUTOMATIC", "health": "HEALTHY", "pid": 10}, Metrics: map[string]hm.Metric{"up": gauge(1, "1"), "cpu_percent": gauge(3, "%")}})
	vmon.Target = machine
	points, res = legacyPoints(t, vmon)
	resource(res, shared)
	if one(t, points, "agentless.service.up", map[string]string{"service.name": "vpxd", "vcenter.service.health": "HEALTHY", "service.pid": "10"}) != 1 ||
		one(t, points, "agentless.service.cpu.utilization", map[string]string{"service.name": "vpxd"}) != 3 || len(points["agentless.service.count"]) > 0 {
		t.Errorf("vMon series %v", points)
	}

	_, res = legacyPoints(t, system("s2", at.Add(time.Minute)))
	resource(res, shared)
	resource(res, map[string]string{"host.name": "vcsa.lab.test", "os.name": "VMware vCenter", "agentless.vcenter.instance_uuid": "vc-uuid"})

	failed := legacyBatch("v2", hm.Hypervisor, "vcsa.local", at.Add(time.Minute))
	failed.Target, failed.Health = center, hm.Health{Status: "failed", Code: "credentials_unavailable"}
	points, res = legacyPoints(t, failed)
	if len(points) != 0 {
		t.Errorf("a failed vCenter API marks the appliance: %v", points)
	}
	resource(res, shared)
}

func TestLocalVCenterApplianceCountsDropsAsErrors(t *testing.T) {
	t0 := time.Date(2026, 1, 2, 3, 0, 0, 0, time.UTC)
	eth0 := func(drops float64) hm.Record {
		return hm.Record{ID: "eth0", Attributes: map[string]any{"interface": "eth0", "scope": "host_interface", "mac_address": "00:0c:29:00:00:01", "addresses": []any{"10.0.0.8/24"}},
			Metrics: map[string]hm.Metric{"received_bytes": counter(1000, "By"), "sent_bytes": counter(1000, "By"), "receive_errors": counter(0, "{error}"),
				"send_errors": counter(0, "{error}"), "receive_drops": counter(drops, "{packet}"), "send_drops": counter(0, "{packet}")}}
	}
	batch := func(id string, target hm.TargetIdentity, at time.Time, drops float64) hm.Batch {
		b := legacyBatch(id, hm.Network, target.ID, at, eth0(drops))
		b.Target = target
		return b
	}
	appliance := hm.TargetIdentity{ID: "local-drops", Class: asset.VirtualizationManager, Address: "vcsa-drops.local", OS: "linux", Transport: "local", Resource: "vcsa-drops.local"}
	legacyPoints(t, batch("a1", appliance, t0, 100))
	points, _ := legacyPoints(t, batch("a2", appliance, t0.Add(time.Minute), 130))
	iface := map[string]string{"agentless.network.interface.name": "eth0"}
	if got := one(t, points, "system.network.errors", map[string]string{"device": "eth0", "direction": "receive"}); got != 130 {
		t.Errorf("appliance errors %v, want errors+drops 130", got)
	}
	if got := one(t, points, "agentless.network.interface.received_errors_per_min", iface); math.Abs(got-30) > 1e-9 {
		t.Errorf("appliance errors per min %v, want 30", got)
	}
	if got := one(t, points, "agentless.network.errors_per_min.summary", map[string]string{"direction": "receive"}); math.Abs(got-30) > 1e-9 {
		t.Errorf("appliance errors summary %v, want 30", got)
	}
	if len(points["agentless.network.errors_per_min.summary"]) != 1 {
		t.Errorf("no transmit drops, yet %v", points["agentless.network.errors_per_min.summary"])
	}

	// Any other host keeps errors and drops apart, as before.
	host := hm.TargetIdentity{ID: "linux-drops", Class: asset.Server, Address: "10.0.0.9", OS: "linux", Transport: "local"}
	legacyPoints(t, batch("h1", host, t0, 100))
	points, _ = legacyPoints(t, batch("h2", host, t0.Add(time.Minute), 130))
	if len(points["system.network.errors"]) != 0 || len(points["agentless.network.errors_per_min.summary"]) != 0 ||
		one(t, points, "agentless.network.interface.received_errors_per_min", iface) != 0 {
		t.Errorf("drops counted as errors on an ordinary host: %v %v", points["system.network.errors"], points["agentless.network.errors_per_min.summary"])
	}
}

func TestLocalVCenterApplianceServiceTotalsIncludeVMon(t *testing.T) {
	at := time.Date(2026, 1, 2, 3, 0, 0, 0, time.UTC)
	machine := hm.TargetIdentity{ID: "local-svc", Class: asset.VirtualizationManager, Address: "vcsa-svc.local", OS: "linux", Transport: "local", Resource: "vcsa-svc.local"}
	unit := func(name string, up, expected float64) hm.Record {
		return hm.Record{ID: name, Attributes: map[string]any{"name": name, "active_state": "active"}, Metrics: map[string]hm.Metric{"up": gauge(up, "1"), "expected_running": gauge(expected, "1")}}
	}
	services := func(id string, at time.Time) hm.Batch {
		b := legacyBatch(id, hm.Services, "local-svc", at, unit("crond.service", 1, 1), unit("broken.service", 0, 1))
		b.Target = machine
		return b
	}
	vmon := func(id string, at time.Time, health hm.Health, names ...string) hm.Batch {
		all := map[string][2]string{"vpxd": {"STARTED", "AUTOMATIC"}, "vsan-health": {"STOPPED", "AUTOMATIC"}, "vcha": {"STOPPED", "MANUAL"}, "crond": {"STARTED", "AUTOMATIC"}}
		var recs []hm.Record
		for _, name := range names {
			recs = append(recs, hm.Record{ID: "vsphere:service:" + name, Attributes: map[string]any{"kind": "appliance_service", "name": name, "state": all[name][0], "startup_type": all[name][1]},
				Metrics: map[string]hm.Metric{"up": gauge(map[bool]float64{true: 1}[all[name][0] == "STARTED"], "1")}})
		}
		b := legacyBatch(id, hm.Hypervisor, "local-svc", at, recs...)
		b.Target, b.Health = machine, health
		return b
	}
	totals := func(b hm.Batch, count, running, stopped, failed float64) {
		t.Helper()
		points, _ := legacyPoints(t, b)
		for name, want := range map[string]float64{"agentless.service.count": count, "agentless.service.running_count": running,
			"agentless.service.stopped_count": stopped, "agentless.service.failed_count": failed} {
			if got := one(t, points, name, nil); got != want || len(points[name]) != 1 {
				t.Errorf("%s: %s = %v (%d points), want %v", b.ID, name, got, len(points[name]), want)
			}
		}
	}

	totals(services("s1", at), 2, 1, 1, 1) // before any vMon reading: the units alone
	points, _ := legacyPoints(t, vmon("m1", at, hm.Health{Status: "ok"}, "vpxd", "vsan-health", "vcha", "crond"))
	if len(points["agentless.service.count"]) != 0 || len(points["agentless.service.up"]) != 4 {
		t.Errorf("the vMon batch sends totals or misses services: %v", points)
	}
	// crond is also a unit, so it counts once: 2 units + vpxd, vsan-health and vcha.
	totals(services("s2", at.Add(30*time.Second)), 5, 2, 3, 2)
	legacyPoints(t, vmon("m2", at.Add(time.Minute), hm.Health{Status: "ok", Partial: true}, "vpxd"))
	totals(services("s3", at.Add(time.Minute)), 5, 2, 3, 2) // a partial reading keeps the last complete one
	legacyPoints(t, vmon("m3", at.Add(2*time.Minute), hm.Health{Status: "failed", Code: "dependency_missing"}))
	totals(services("s4", at.Add(2*time.Minute)), 2, 1, 1, 1) // vMon unreadable: its services are not counted
}
