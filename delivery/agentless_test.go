package delivery

import (
	"math"
	"testing"
	"time"

	hm "github.com/Ceburu-Systems-Inc/ceburu-host-monitor"
	"github.com/Ceburu-Systems-Inc/ceburu-host-monitor/asset"
)

type legacyPoint struct {
	value  float64
	labels map[string]string
}

func legacyPoints(t *testing.T, b hm.Batch) (map[string][]legacyPoint, map[string]string) {
	t.Helper()
	o, err := newOTLPBatch(b)
	if err != nil {
		t.Fatal(err)
	}
	points := map[string][]legacyPoint{}
	for _, m := range o.points {
		for _, p := range m.GetGauge().GetDataPoints() {
			labels := map[string]string{}
			for _, kv := range p.Attributes {
				labels[kv.Key] = kv.Value.GetStringValue()
			}
			points[m.Name] = append(points[m.Name], legacyPoint{p.GetAsDouble(), labels})
		}
	}
	resource := map[string]string{}
	for _, kv := range o.res.Attributes {
		resource[kv.Key] = kv.Value.GetStringValue()
	}
	return points, resource
}

func one(t *testing.T, points map[string][]legacyPoint, name string, labels map[string]string) float64 {
	t.Helper()
	for _, p := range points[name] {
		match := true
		for k, v := range labels {
			match = match && p.labels[k] == v
		}
		if match {
			return p.value
		}
	}
	t.Fatalf("no %s point with %v in %v", name, labels, points[name])
	return 0
}

func legacyBatch(id string, group hm.Group, target string, at time.Time, records ...hm.Record) hm.Batch {
	return hm.Batch{ID: id, ObservedAt: at, CollectorID: "c1", Group: group, Records: records, Health: hm.Health{Status: "ok"},
		Target: hm.TargetIdentity{ID: target, Class: asset.Server, Address: "10.0.0.5", OS: "windows", Transport: "winrm"}}
}

func gauge(v float64, unit string) hm.Metric { return hm.Metric{Value: v, Unit: unit, Type: "gauge"} }
func counter(v float64, unit string) hm.Metric {
	return hm.Metric{Value: v, Unit: unit, Type: "counter"}
}

func TestLegacySystemMetricsAndResource(t *testing.T) {
	at := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	host := hm.Record{ID: "host", Attributes: map[string]any{"hostname": "WIN1", "os_name": "Windows Server 2022", "os_version": "10.0.20348", "host_id": "guid-1",
		"manufacturer": "VMware, Inc.", "model": "VMware7,1", "serial": "S1", "logged_in_users": []any{"D\\a", "D\\b"}}, Metrics: map[string]hm.Metric{
		"cpu_percent": gauge(25, "%"), "uptime": gauge(100, "s"), "memory_total": gauge(1000, "By"), "memory_used": gauge(400, "By"), "memory_used_percent": gauge(40, "%"),
		"swap_total": gauge(200, "By"), "swap_used": gauge(50, "By"), "process_count": gauge(80, "{process}"), "cpu_logical_processors": gauge(4, "1"),
		"cpu_current_frequency_ghz": gauge(2.5, "GHz"), "load_1": gauge(0, "1")}}
	core := hm.Record{ID: "cpu:1", Attributes: map[string]any{"cpu": "1"}, Metrics: map[string]hm.Metric{"usage_per_core": gauge(50, "%")}}
	points, res := legacyPoints(t, legacyBatch("s1", hm.System, "sys-host", at, host, core))
	if one(t, points, "agentless.collection.success", nil) != 1 || one(t, points, "system.cpu.utilization", nil) != 0.25 || one(t, points, "system.memory.utilization", nil) != 0.4 {
		t.Fatalf("scalars: %v", points)
	}
	if one(t, points, "system.memory.usage", map[string]string{"state": "free"}) != 600 || one(t, points, "system.paging.usage", map[string]string{"state": "free"}) != 150 {
		t.Fatal("free state")
	}
	if one(t, points, "agentless.cpu.usage_per_core", map[string]string{"cpu": "1"}) != 0.5 || one(t, points, "agentless.process.count", nil) != 80 {
		t.Fatal("core/process count")
	}
	if len(points["system.cpu.load_average.1m"]) != 0 {
		t.Fatal("zero load average is not a reading")
	}
	want := map[string]string{"host.name": "WIN1", "host.id": "sys-host", "agentless.machine.id": "guid-1", "host.ip": "10.0.0.5", "host.type": "Windows Server", "os.type": "windows",
		"os.name": "Windows Server 2022", "device.serial.number": "S1", "agentless.platform.type": "virtual", "agentless.logged_in_users": `D\a,D\b`,
		"agentless.protocol": "WinRM", "agentless.monitoring.status": "monitoring", "agent.id": "c1"}
	for k, v := range want {
		if res[k] != v {
			t.Errorf("resource %s = %q, want %q", k, res[k], v)
		}
	}
	// A later batch of another group carries the identity learned from the system batch.
	_, res = legacyPoints(t, legacyBatch("n0", hm.Network, "sys-host", at))
	if res["host.name"] != "WIN1" || res["agentless.machine.id"] != "guid-1" {
		t.Fatalf("identity not carried: %v", res)
	}
}

func TestLegacyRatesFromConsecutiveSamples(t *testing.T) {
	t0 := time.Date(2026, 1, 2, 3, 0, 0, 0, time.UTC)
	iface := func(rx, tx, errs float64) hm.Record {
		return hm.Record{ID: "Ethernet", Attributes: map[string]any{"interface": "Ethernet", "scope": "host_interface", "mac_address": "AA:BB:CC:DD:EE:FF", "state": "Up", "ipv4": "10.0.0.5"},
			Metrics: map[string]hm.Metric{"received_bytes": counter(rx, "By"), "sent_bytes": counter(tx, "By"), "receive_errors": counter(errs, "{error}"), "send_errors": counter(0, "{error}")}}
	}
	first := legacyBatch("r1", hm.Network, "rate-host", t0, iface(1000, 2000, 10))
	points, res := legacyPoints(t, first)
	if len(points["agentless.network.interface.received_kibs"]) != 0 || one(t, points, "system.network.io", map[string]string{"direction": "receive", "device": "Ethernet"}) != 1000 {
		t.Fatalf("first sample: %v", points)
	}
	if res["host.mac"] != "aa:bb:cc:dd:ee:ff" {
		t.Fatalf("host.mac %q", res["host.mac"])
	}
	second := legacyBatch("r2", hm.Network, "rate-host", t0.Add(10*time.Second), iface(1000+10240, 2000+20480, 70))
	points, _ = legacyPoints(t, second)
	l := map[string]string{"agentless.network.interface.name": "Ethernet", "agentless.network.interface.mac": "aa:bb:cc:dd:ee:ff"}
	if got := one(t, points, "agentless.network.interface.received_kibs", l); math.Abs(got-8) > 1e-9 {
		t.Fatalf("received kibs %v", got)
	}
	if got := one(t, points, "agentless.network.interface.received_errors_per_min", l); math.Abs(got-360) > 1e-9 {
		t.Fatalf("errors per min %v", got)
	}
	if got := one(t, points, "agentless.network.throughput.total_kibps", nil); math.Abs(got-24) > 1e-9 {
		t.Fatalf("total %v", got)
	}
	// Planning the same batch again must give the same answer, and an older replay none.
	again, _ := legacyPoints(t, second)
	if len(again["agentless.network.interface.received_kibs"]) != 1 {
		t.Fatal("re-planned batch lost its rates")
	}
	replay, _ := legacyPoints(t, legacyBatch("r0", hm.Network, "rate-host", t0.Add(5*time.Second), iface(5, 5, 0)))
	if len(replay["agentless.network.interface.received_kibs"]) != 0 {
		t.Fatal("replayed batch produced a rate")
	}
}

func TestLegacyStorageDisksProcessesAndServices(t *testing.T) {
	t0 := time.Date(2026, 1, 2, 3, 0, 0, 0, time.UTC)
	target := "mix-host"
	_, _ = legacyPoints(t, legacyBatch("sys", hm.System, target, t0, hm.Record{ID: "host", Metrics: map[string]hm.Metric{"memory_total": gauge(1000, "By"), "cpu_logical_processors": gauge(2, "1")}}))

	volume := func(device, mount, fs string, total, used float64) hm.Record {
		return hm.Record{ID: device + ":" + mount, Attributes: map[string]any{"device": device, "mountpoint": mount, "filesystem": fs},
			Metrics: map[string]hm.Metric{"total": gauge(total, "By"), "used": gauge(used, "By"), "free": gauge(total-used, "By")}}
	}
	disk := func(rd, wr, ops, ioTime float64) hm.Record {
		return hm.Record{ID: "disk:sda", Attributes: map[string]any{"disk": "sda"}, Metrics: map[string]hm.Metric{"read_bytes": counter(rd, "By"), "write_bytes": counter(wr, "By"),
			"read_ops": counter(ops, "{operation}"), "write_ops": counter(ops, "{operation}"), "io_time": counter(ioTime, "s")}}
	}
	records := func(rd, wr, ops, ioTime float64) []hm.Record {
		return []hm.Record{volume("/dev/sda1", "/", "ext4", 1000, 250), volume("/dev/sda1", "/bind", "ext4", 1000, 250), volume("tmpfs", "/run", "tmpfs", 100, 1), disk(rd, wr, ops, ioTime)}
	}
	points, _ := legacyPoints(t, legacyBatch("st1", hm.Storage, target, t0, records(0, 0, 0, 0)...))
	if len(points["system.filesystem.usage"]) != 3 || one(t, points, "system.filesystem.utilization", map[string]string{"mountpoint": "/"}) != 0.25 || one(t, points, "system.disk.utilization", nil) != 0.25 {
		t.Fatalf("filesystems: %v", points)
	}
	if len(points["system.disk.io"]) != 0 {
		t.Fatal("rates before a second sample")
	}
	points, _ = legacyPoints(t, legacyBatch("st2", hm.Storage, target, t0.Add(10*time.Second), records(10000, 20000, 50, 20)...))
	if one(t, points, "system.disk.io", map[string]string{"device": "sda", "direction": "write"}) != 2000 || one(t, points, "agentless.disk.iops", map[string]string{"device": "sda"}) != 10 ||
		one(t, points, "system.disk.io_utilization", map[string]string{"device": "sda"}) != 1 {
		t.Fatalf("disk rates: %v", points)
	}

	proc := func(pid, name string, cpu, mem float64) hm.Record {
		return hm.Record{ID: pid + ":1", Attributes: map[string]any{"pid": pid, "parent_pid": "1", "name": name, "state": "S"},
			Metrics: map[string]hm.Metric{"cpu_user": counter(cpu, "s"), "cpu_system": counter(0, "s"), "resident_memory": gauge(mem, "By"), "threads": gauge(3, "{thread}"), "write_bytes": counter(cpu*1000, "By")}}
	}
	_, _ = legacyPoints(t, legacyBatch("p1", hm.Processes, target, t0, proc("10", "nginx", 0, 100), proc("11", "nginx", 0, 50)))
	points, _ = legacyPoints(t, legacyBatch("p2", hm.Processes, target, t0.Add(10*time.Second), proc("10", "nginx", 5, 100), proc("11", "nginx", 0, 50)))
	labels := map[string]string{"process.pid": "10", "process.command": "nginx", "process.class_id": "process.nginx", "process.ppid": "1"}
	if got := one(t, points, "process.cpu.utilization", labels); math.Abs(got-0.25) > 1e-9 {
		t.Fatalf("process cpu %v", got)
	}
	if one(t, points, "process.memory.utilization", labels) != 0.1 || one(t, points, "agentless.process.disk.write_bytes_per_sec", labels) != 500 {
		t.Fatal("process memory/disk")
	}
	info := map[string]string{"process.pid": "11", "process.state": "running", "process.count": "2"}
	if one(t, points, "agentless.process.info", info) != 1 || one(t, points, "agentless.process.count", nil) != 2 || one(t, points, "agentless.process.thread_count", nil) != 6 {
		t.Fatalf("process info: %v", points["agentless.process.info"])
	}

	svc := func(name, state string, up, expected, cpu float64) hm.Record {
		return hm.Record{ID: name, Attributes: map[string]any{"name": name, "state": state, "start_mode": "Auto", "pid": 7}, Metrics: map[string]hm.Metric{"up": gauge(up, "1"),
			"expected_running": gauge(expected, "1"), "restarts": gauge(2, "{restart}"), "restart_window_hours": gauge(24, "h"), "cpu_time": counter(cpu, "s"), "working_set": gauge(100, "By")}}
	}
	_, _ = legacyPoints(t, legacyBatch("v1", hm.Services, target, t0, svc("W3SVC", "Running", 1, 1, 0), svc("Spooler", "Stopped", 0, 1, 0)))
	points, _ = legacyPoints(t, legacyBatch("v2", hm.Services, target, t0.Add(10*time.Second), svc("W3SVC", "Running", 1, 1, 10), svc("Spooler", "Stopped", 0, 1, 0)))
	sl := map[string]string{"service.name": "W3SVC", "service.state": "Running", "service.start_type": "Auto", "service.class_id": "service.w3svc"}
	if one(t, points, "agentless.service.up", sl) != 1 || one(t, points, "agentless.service.failure_frequency", sl) != 2 || one(t, points, "agentless.service.cpu.utilization", sl) != 50 ||
		one(t, points, "agentless.service.memory.utilization", sl) != 10 || one(t, points, "agentless.service.process_count", sl) != 2 {
		t.Fatalf("service points: %v", points)
	}
	if one(t, points, "agentless.service.count", nil) != 2 || one(t, points, "agentless.service.running_count", nil) != 1 || one(t, points, "agentless.service.failed_count", nil) != 1 {
		t.Fatal("service rollups")
	}
}

func TestLegacyFailedBatchKeepsHeartbeatAndStatus(t *testing.T) {
	b := legacyBatch("f1", hm.System, "failed-host", time.Date(2026, 1, 2, 3, 0, 0, 0, time.UTC))
	b.Health = hm.Health{Status: "failed", Code: "permission_denied"}
	points, res := legacyPoints(t, b)
	if len(points) != 1 || one(t, points, "agentless.collection.success", nil) != 0 {
		t.Fatalf("points %v", points)
	}
	if res["agentless.monitoring.status"] != "failed" || res["agentless.monitoring.error_situation"] != "auth_failed" || res["agentless.protocol"] != "" {
		t.Fatalf("resource %v", res)
	}
}

func TestLegacyFailedOtherGroupDoesNotFailHost(t *testing.T) {
	b := legacyBatch("f2", hm.Services, "failed-services-host", time.Date(2026, 1, 2, 3, 0, 0, 0, time.UTC))
	b.Health = hm.Health{Status: "failed", Code: "permission_denied"}
	points, res := legacyPoints(t, b)
	if len(points) != 0 || res["agentless.monitoring.status"] != "monitoring" {
		t.Fatalf("points %v resource %v", points, res)
	}
}

func TestUnmappedGroupsKeepGenericMetrics(t *testing.T) {
	b := legacyBatch("g1", hm.Files, "generic-host", time.Date(2026, 1, 2, 3, 0, 0, 0, time.UTC), hm.Record{ID: "pkg", Metrics: map[string]hm.Metric{"size": gauge(5, "By")}})
	o, err := newOTLPBatch(b)
	if err != nil || len(o.points) != 1 || o.points[0].Name != "ceburu.host.files.size" {
		t.Fatalf("%v %v", o.points, err)
	}
}

func TestLegacyPlatformTypePrefersVirtualizationHint(t *testing.T) {
	at := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	for _, c := range []struct{ virt, vendor, want string }{{"kvm", "", "virtual"}, {"none", "QEMU", "physical"}, {"", "Dell Inc.", "physical"}} {
		host := hm.Record{ID: "host", Attributes: map[string]any{"hostname": "L1", "manufacturer": c.vendor, "virtualization": c.virt}}
		_, res := legacyPoints(t, legacyBatch("vt-"+c.virt+c.vendor, hm.System, "virt-host-"+c.virt+c.vendor, at, host))
		if res["agentless.platform.type"] != c.want {
			t.Errorf("virt %q vendor %q: %q, want %q", c.virt, c.vendor, res["agentless.platform.type"], c.want)
		}
	}
}

func TestLegacyProcessCommandLineAndServiceDependencies(t *testing.T) {
	at := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	proc := hm.Record{ID: "10:1", Attributes: map[string]any{"pid": 10, "parent_pid": 1, "name": "nginx", "state": "not_responding", "command_line": "nginx -g daemon off;"},
		Metrics: map[string]hm.Metric{"resident_memory": gauge(100, "By")}}
	points, _ := legacyPoints(t, legacyBatch("cl1", hm.Processes, "cl-host", at, proc))
	for _, name := range []string{"agentless.process.info", "process.memory.usage"} {
		one(t, points, name, map[string]string{"process.pid": "10", "process.command_line": "nginx -g daemon off;"})
	}
	one(t, points, "agentless.process.info", map[string]string{"process.state": "not_responding"})

	svc := hm.Record{ID: "ssh.service", Attributes: map[string]any{"name": "ssh.service", "state": "active", "depends_on": "sysinit.target;system.slice", "account": "root"},
		Metrics: map[string]hm.Metric{"up": gauge(1, "1")}}
	points, _ = legacyPoints(t, legacyBatch("dep1", hm.Services, "cl-host", at, svc))
	one(t, points, "agentless.service.up", map[string]string{"service.depends_on": "sysinit.target;system.slice", "service.account": "root"})
}

func snmpBatch(id string, group hm.Group, at time.Time, records ...hm.Record) hm.Batch {
	b := legacyBatch(id, group, "sw1", at, records...)
	b.Target = hm.TargetIdentity{ID: "sw1", Address: "10.0.0.9", OS: "network", Transport: "snmp"}
	return b
}

func TestLegacySNMPDeviceSystemAndResource(t *testing.T) {
	at := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	host := hm.Record{ID: "host", Attributes: map[string]any{"name": "core-sw", "description": "Cisco IOS Software", "os_name": "Cisco IOS Software", "os_version": "15.0(2)SE",
		"manufacturer": "Cisco", "model": "WS-C2960", "serial": "FOC1", "host_id": "FOC1", "object_id": "1.3.6.1.4.1.9.1.1"}, Metrics: map[string]hm.Metric{
		"cpu_percent": gauge(15, "%"), "memory_total": gauge(1200, "By"), "memory_used": gauge(700, "By"), "memory_used_percent": gauge(58, "%"), "uptime": gauge(3600, "s"),
		"cpu_logical_processors": gauge(2, "{cpu}"), "cpu_cores": gauge(2, "{cpu}"), "process_count": gauge(87, "{process}"), "load_1": gauge(0.15, "1")}}
	points, res := legacyPoints(t, snmpBatch("s1", hm.System, at, host, hm.Record{ID: "cpu:0", Attributes: map[string]any{"cpu": "0"}, Metrics: map[string]hm.Metric{"usage_per_core": gauge(10, "%")}}))
	if one(t, points, "system.cpu.utilization", nil) != 0.15 || one(t, points, "system.memory.usage", map[string]string{"state": "used"}) != 700 ||
		one(t, points, "system.memory.usage", map[string]string{"state": "total"}) != 1200 || one(t, points, "system.uptime", nil) != 3600 ||
		one(t, points, "agentless.cpu.usage_per_core", map[string]string{"cpu": "0"}) != 0.1 || one(t, points, "system.cpu.load_average.1m", nil) != 0.15 {
		t.Fatalf("system points: %v", points)
	}
	for key, want := range map[string]string{"host.name": "core-sw", "host.type": "Network Device", "os.name": "Cisco IOS Software", "os.version": "15.0(2)SE", "device.manufacturer": "Cisco",
		"device.model.name": "WS-C2960", "device.serial.number": "FOC1", "agentless.machine.id": "FOC1", "agentless.protocol": "SNMP", "host.ip": "10.0.0.9", "os.type": "network"} {
		if res[key] != want {
			t.Errorf("%s = %q, want %q", key, res[key], want)
		}
	}
}

func TestLegacySNMPFirewallClassKeepsItsHostType(t *testing.T) {
	b := snmpBatch("s1", hm.System, time.Now(), hm.Record{ID: "host", Metrics: map[string]hm.Metric{"cpu_percent": gauge(1, "%")}})
	b.Target.Class = asset.Firewall
	if _, res := legacyPoints(t, b); res["host.type"] != "Firewall" {
		t.Fatalf("host.type %q", res["host.type"])
	}
}

func TestLegacySNMPStorageBecomesFilesystemUsage(t *testing.T) {
	at := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	flash := hm.Record{ID: "fs:1", Attributes: map[string]any{"mountpoint": "flash"}, Metrics: map[string]hm.Metric{"total": gauge(1000, "By"), "used": gauge(600, "By"), "free": gauge(400, "By")}}
	points, _ := legacyPoints(t, snmpBatch("d1", hm.Storage, at, flash))
	if one(t, points, "system.filesystem.usage", map[string]string{"mountpoint": "flash", "state": "used"}) != 600 || one(t, points, "system.filesystem.usage", map[string]string{"mountpoint": "flash", "state": "total"}) != 1000 ||
		one(t, points, "agentless.disk.usage", map[string]string{"state": "total"}) != 1000 {
		t.Fatalf("storage points: %v", points)
	}
}

func TestLegacySNMPInterfacesFeedRatesAndLabels(t *testing.T) {
	at := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	iface := func(rx, tx, errs float64) hm.Record {
		return hm.Record{ID: "7", Attributes: map[string]any{"interface_index": "7", "name": "Gi0/7", "mac_address": "00:11:22:33:44:55", "ipv4": "10.0.0.9", "operational_status": "1"},
			Metrics: map[string]hm.Metric{"received_bytes": counter(rx, "By"), "sent_bytes": counter(tx, "By"), "receive_errors": counter(errs, "{error}"), "send_errors": counter(0, "{error}"), "speed": gauge(1e9, "bit/s")}}
	}
	down := hm.Record{ID: "8", Attributes: map[string]any{"name": "Gi0/8", "operational_status": "2"}, Metrics: map[string]hm.Metric{"received_bytes": counter(0, "By")}}
	legacyPoints(t, snmpBatch("n1", hm.Network, at, iface(0, 0, 0), down))
	points, res := legacyPoints(t, snmpBatch("n2", hm.Network, at.Add(10*time.Second), iface(10240, 20480, 5), down))
	labels := map[string]string{"agentless.network.interface.name": "Gi0/7", "agentless.network.interface.mac": "00:11:22:33:44:55", "agentless.network.interface.ipv4": "10.0.0.9"}
	if one(t, points, "system.network.io", map[string]string{"device": "Gi0/7", "direction": "receive"}) != 10240 ||
		one(t, points, "agentless.network.interface.received_kibs", labels) != 8 || one(t, points, "agentless.network.interface.sent_kibs", labels) != 16 ||
		one(t, points, "agentless.network.interface.received_errors_per_min", labels) != 30 || one(t, points, "agentless.network.throughput.total_kibps", nil) != 24 {
		t.Fatalf("interface points: %v", points)
	}
	if one(t, points, "system.network.io", map[string]string{"device": "Gi0/8", "direction": "receive"}) != 0 {
		t.Fatal("SNMP lists down interfaces too")
	}
	if res["host.mac"] != "00:11:22:33:44:55" {
		t.Fatalf("host.mac %q", res["host.mac"])
	}
}

func TestLegacyPingMetricsAndNoHeartbeat(t *testing.T) {
	at := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	rec := func(up, loss, received float64) hm.Record {
		return hm.Record{ID: "ping", Attributes: map[string]any{"address": "10.0.0.9"}, Metrics: map[string]hm.Metric{"up": gauge(up, "1"), "latency_ms": gauge(4, "ms"), "jitter_ms": gauge(1.5, "ms"),
			"packet_loss": gauge(loss, "%"), "packets_sent": gauge(4, "{packet}"), "packets_received": gauge(received, "{packet}")}}
	}
	points, _ := legacyPoints(t, snmpBatch("p1", hm.Ping, at, rec(1, 25, 3)))
	for name, want := range map[string]float64{"agentless.network.ping.up": 1, "agentless.network.ping.latency_ms": 4, "agentless.network.ping.jitter_ms": 1.5,
		"agentless.network.ping.packet_loss": 0.25, "agentless.network.ping.packets_sent": 4, "agentless.network.ping.packets_received": 3} {
		if got := one(t, points, name, nil); got != want {
			t.Errorf("%s = %v, want %v", name, got, want)
		}
	}
	if len(points["agentless.collection.success"]) != 0 {
		t.Fatal("a ping batch must not carry the heartbeat: it succeeds precisely when the host is down")
	}
	points, _ = legacyPoints(t, snmpBatch("p2", hm.Ping, at.Add(time.Second), rec(0, 100, 0)))
	if one(t, points, "agentless.network.ping.up", nil) != 0 || one(t, points, "agentless.network.ping.packet_loss", nil) != 1 {
		t.Fatalf("down: %v", points)
	}
}

func TestLegacyRecordInChangesIsCountedOnce(t *testing.T) {
	proc := func(id string) hm.Record {
		return hm.Record{ID: id, Attributes: map[string]any{"pid": id, "name": "app"}, Metrics: map[string]hm.Metric{"resident_memory": gauge(10, "By"), "threads": gauge(3, "1")}}
	}
	b := legacyBatch("d1", hm.Processes, "dup-host", time.Date(2026, 1, 2, 3, 0, 0, 0, time.UTC), proc("1"), proc("2"))
	added := proc("2")
	b.Changes = []hm.Change{{Operation: "added", Record: &added}}
	points, _ := legacyPoints(t, b)
	if one(t, points, "agentless.process.count", nil) != 2 || one(t, points, "agentless.process.thread_count", nil) != 6 {
		t.Fatalf("counts %v %v", points["agentless.process.count"], points["agentless.process.thread_count"])
	}
}

func TestLegacyFailureStaysUntilSystemRecovers(t *testing.T) {
	at := time.Date(2026, 1, 2, 3, 0, 0, 0, time.UTC)
	down := legacyBatch("s1", hm.System, "sticky-host", at)
	down.Health = hm.Health{Status: "failed", Code: "permission_denied"}
	legacyPoints(t, down)
	_, res := legacyPoints(t, legacyBatch("p1", hm.Ping, "sticky-host", at.Add(time.Second)))
	if res["agentless.monitoring.status"] != "failed" || res["agentless.monitoring.error_situation"] != "auth_failed" {
		t.Fatalf("ping resource %v", res)
	}
	legacyPoints(t, legacyBatch("s2", hm.System, "sticky-host", at.Add(time.Minute)))
	_, res = legacyPoints(t, legacyBatch("p2", hm.Ping, "sticky-host", at.Add(time.Minute+time.Second)))
	if res["agentless.monitoring.status"] != "monitoring" {
		t.Fatalf("recovered resource %v", res)
	}
}

// An excluded device sends only the outcome marker and the status "ignored": no collection.success, which
// would make a skipped device look healthy.
func TestLegacyIgnoredBatchSendsOnlyOutcomeAndStatus(t *testing.T) {
	b := legacyBatch("ig1", hm.System, "pm-04", time.Date(2026, 1, 2, 3, 0, 0, 0, time.UTC))
	b.Health = hm.Health{Status: "ignored", Code: "user_excluded"}
	points, res := legacyPoints(t, b)
	if len(points) != 1 || one(t, points, "agentless.monitoring.outcome", nil) != 1 || points["agentless.collection.success"] != nil {
		t.Fatalf("points %v", points)
	}
	if res["agentless.monitoring.status"] != "ignored" || res["agentless.protocol"] != "" || res["agentless.monitoring.error_situation"] != "" {
		t.Fatalf("resource %v", res)
	}
}
