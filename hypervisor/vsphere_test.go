package hypervisor

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"math"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/vmware/govmomi"
	"github.com/vmware/govmomi/find"
	"github.com/vmware/govmomi/simulator"
	"github.com/vmware/govmomi/vim25"
	"github.com/vmware/govmomi/vim25/soap"
	"github.com/vmware/govmomi/vim25/types"

	hostmonitor "github.com/Ceburu-Systems-Inc/ceburu-host-monitor"
	"github.com/Ceburu-Systems-Inc/ceburu-host-monitor/transport"
)

func simulatedVSphere(t *testing.T) (*simulator.Server, hostmonitor.Request, credentialsFunc) {
	t.Helper()
	resetOwners(t)
	model := simulator.VPX()
	if err := model.Create(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(model.Remove)
	model.Service.TLS = &tls.Config{MinVersion: tls.VersionTLS12}
	server := model.Service.NewServer()
	t.Cleanup(server.Close)
	ca := filepath.Join(t.TempDir(), "ca.pem")
	if err := os.WriteFile(ca, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: server.Certificate().Raw}), 0600); err != nil {
		t.Fatal(err)
	}
	password, _ := server.URL.User.Password()
	creds := credentialsFunc(func(context.Context, string) (transport.Credential, error) {
		return transport.Credential{Username: server.URL.User.Username(), Password: password, TLSCAFile: ca}, nil
	})
	req := request("")
	req.Target.Transport = "vsphere"
	req.Target.OS = "esxi"
	req.Target.Address = server.URL.Host
	req.Target.CredentialRefs = []string{"test"}
	req.MaxRecords = 4000
	return server, req, creds
}

func byID(t *testing.T, records []hostmonitor.Record, id string) hostmonitor.Record {
	t.Helper()
	for _, r := range records {
		if r.ID == id {
			return r
		}
	}
	t.Fatalf("no record %q", id)
	return hostmonitor.Record{}
}

func firstOfKind(t *testing.T, records []hostmonitor.Record, kind string) hostmonitor.Record {
	t.Helper()
	for _, r := range records {
		if r.Attributes["kind"] == kind {
			return r
		}
	}
	t.Fatalf("no %s record", kind)
	return hostmonitor.Record{}
}

func TestVSphereSimulatorInventoryPropertiesAndPerformance(t *testing.T) {
	server, req, creds := simulatedVSphere(t)
	ctx := context.Background()
	client, err := govmomi.NewClient(ctx, server.URL, true)
	if err != nil {
		t.Fatal(err)
	}
	finder := find.NewFinder(client.Client)
	dc, err := finder.DefaultDatacenter(ctx)
	if err != nil {
		t.Fatal(err)
	}
	finder.SetDatacenter(dc)
	vm, err := finder.VirtualMachine(ctx, "DC0_H0_VM0")
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"parent", "child"} {
		task, e := vm.CreateSnapshot(ctx, name, "d-"+name, false, false)
		if e != nil {
			t.Fatal(e)
		}
		if e = task.Wait(ctx); e != nil {
			t.Fatal(e)
		}
	}
	off, err := finder.VirtualMachine(ctx, "DC0_H0_VM1")
	if err != nil {
		t.Fatal(err)
	}
	if task, e := off.PowerOff(ctx); e != nil || task.Wait(ctx) != nil {
		t.Fatalf("power off: %v", e)
	}

	out, err := Builtin(nil, creds).Collect(ctx, req)
	if err != nil {
		t.Fatal(err)
	}
	if out.Partial {
		t.Fatal("simulator collection reported partial")
	}

	host := firstOfKind(t, out.Records, "hypervisor_host")
	for key, want := range map[string]string{"product": "VMware ESXi 8.0.2 build-21997540", "version": "8.0.2", "build": "21997540", "api_version": "8.0.2.0",
		"license_product": "VMware ESX Server", "license_version": "8.0.2", "hostname": "localhost", "managed_by": "127.0.0.1"} {
		if got, _ := host.Attributes[key].(string); got != want {
			t.Errorf("host %s = %q, want %q", key, got, want)
		}
	}
	if host.Attributes["standalone"] != false || host.Attributes["maintenance_mode"] != false {
		t.Errorf("host flags %v", host.Attributes)
	}
	for _, name := range []string{"cpu.socket_count", "cpu.thread_count", "cpu.core_count", "memory.total", "uptime"} {
		if _, ok := host.Metrics[name]; !ok {
			t.Errorf("host metric %s missing", name)
		}
	}

	machine := byID(t, out.Records, "vsphere:VirtualMachine:"+vm.Reference().Value)
	for _, key := range []string{"instance_uuid", "uuid", "moref", "guest_os", "host"} {
		if attrText(machine, key) == "" {
			t.Errorf("vm attribute %s missing: %v", key, machine.Attributes)
		}
	}
	if machine.Metrics["snapshot.count"].Value != 2 {
		t.Errorf("snapshot.count %v", machine.Metrics["snapshot.count"])
	}
	for _, name := range []string{"cpu.usage", "cpu.ready", "net.received", "net.transmitted", "memory.used", "memory.swapped", "cpu.demand", "storage.committed", "storage.uncommitted"} {
		if m, ok := machine.Metrics[name]; !ok || m.Value < 0 {
			t.Errorf("vm metric %s = %+v", name, m)
		}
	}
	// A vCenter's VMs take these from counters only; the simulator has no mem.vmmemctl series.
	if m, ok := machine.Metrics["memory.ballooned"]; ok {
		t.Errorf("memory.ballooned from quick stats: %+v", m)
	}
	stopped := byID(t, out.Records, "vsphere:VirtualMachine:"+off.Reference().Value)
	for _, name := range []string{"cpu.demand", "memory.used", "memory.ballooned", "memory.swapped"} {
		if m, ok := stopped.Metrics[name]; ok {
			t.Errorf("powered-off vm %s = %+v", name, m)
		}
	}
	if m := machine.Metrics["cpu.usage"]; m.Unit != "%" || m.Value > 100 {
		t.Errorf("cpu.usage not a percentage: %+v", m)
	}

	snapshots := 0
	for _, r := range out.Records {
		if r.Attributes["kind"] != "vm_snapshot" {
			continue
		}
		snapshots++
		if attrText(r, "vm_instance_uuid") != attrText(machine, "instance_uuid") || attrText(r, "snapshot_created_at") == "" {
			t.Errorf("snapshot identity %v", r.Attributes)
		}
	}
	if snapshots != 2 {
		t.Fatalf("snapshot records %d", snapshots)
	}

	ds := firstOfKind(t, out.Records, "datastore")
	if attrText(ds, "uuid") == "" || attrText(ds, "maintenance_mode") != "normal" || ds.Metrics["vm_count"].Value < 1 || ds.Metrics["storage.uncommitted"].Unit != "bytes" {
		t.Errorf("datastore %+v", ds)
	}

	prefix := host.ID + ":"
	for _, id := range []string{"nic:vmnic0", "vswitch:vSwitch0", "portgroup:VM Network", "vmk:vmk0", "hba:vmhba0", "lun:mpx.vmhba0:C0:T0:L0", "multipath:mpx.vmhba0:C0:T0:L0"} {
		byID(t, out.Records, prefix+id)
	}
	nic := byID(t, out.Records, prefix+"nic:vmnic0")
	if nic.Metrics["link_up"].Value != 1 || nic.Metrics["speed"].Value != 10000 || nic.Attributes["duplex"] != "full" {
		t.Errorf("nic %+v", nic)
	}
	if pg := byID(t, out.Records, prefix+"portgroup:VM Network"); attrText(pg, "vswitch") != "vSwitch0" {
		t.Errorf("portgroup %+v", pg)
	}
	if mp := byID(t, out.Records, prefix+"multipath:mpx.vmhba0:C0:T0:L0"); mp.Metrics["active_paths"].Value != 1 || attrText(mp, "policy") == "" {
		t.Errorf("multipath %+v", mp)
	}
	if hba := byID(t, out.Records, prefix+"hba:vmhba0"); attrText(hba, "hba_type") != "HostParallelScsiHba" {
		t.Errorf("hba %+v", hba)
	}
}

func TestVSphereRecordCapShedsInventoryBeforeHostAndVMs(t *testing.T) {
	_, req, creds := simulatedVSphere(t)
	req.MaxRecords = 12
	out, err := Builtin(nil, creds).Collect(context.Background(), req)
	if err != nil {
		t.Fatal(err)
	}
	if len(out.Records) != 12 || !out.Partial {
		t.Fatalf("cap %d partial %v", len(out.Records), out.Partial)
	}
	if out.Records[0].Attributes["kind"] != "vcenter" || out.Records[1].Attributes["kind"] != "hypervisor_host" {
		t.Fatalf("first records %v, %v", out.Records[0].Attributes, out.Records[1].Attributes)
	}
}

func TestPerfWindowAggregatesByRollup(t *testing.T) {
	for _, c := range []struct {
		interval time.Duration
		want     int32
	}{{0, 1}, {20 * time.Second, 1}, {21 * time.Second, 2}, {180 * time.Second, 9}, {time.Hour, 15}} {
		if got := perfSampleCount(c.interval); got != c.want {
			t.Errorf("samples for %v = %d, want %d", c.interval, got, c.want)
		}
	}
	for _, c := range []struct {
		counter string
		values  []int64
		want    float64
		ok      bool
	}{
		{"cpu.ready.summation", []int64{10, -1, 30}, 40, true},
		{"disk.maxTotalLatency.latest", []int64{5, 9, -1}, 9, true},
		{"cpu.usage.average", []int64{100, 300, -1}, 200, true},
		{"mem.state.latest", []int64{-1, -1}, 0, false},
	} {
		if got, ok := aggregateSamples(c.counter, c.values); got != c.want || ok != c.ok {
			t.Errorf("%s %v = %v %v", c.counter, c.values, got, ok)
		}
	}
}

func TestPerfMetricsScaleAndRouteInstances(t *testing.T) {
	samples := []perfSample{
		{"cpu.usage.average", "", 2035}, {"cpu.ready.summation", "", 150}, {"net.received.average", "", 12},
		{"net.received.average", "vmnic0", 33}, {"net.errorsRx.summation", "vmnic0", 4},
		{"net.received.average", "", 0}, {"unrelated.counter.average", "", 9},
	}
	vm := perfMetrics(samples, vmPerf)[""]
	if m := vm["cpu.usage"]; math.Abs(m.Value-20.35) > 1e-9 || m.Unit != "%" {
		t.Errorf("cpu.usage %+v", m)
	}
	if vm["cpu.ready"].Value != 150 || vm["cpu.ready"].Unit != "ms" {
		t.Errorf("cpu.ready %+v", vm["cpu.ready"])
	}
	if m, ok := vm["net.received"]; !ok || m.Value != 0 {
		t.Errorf("explicit zero lost: %+v", m)
	}
	nics := perfMetrics(samples, nicPerf)
	if len(nics) != 1 || nics["vmnic0"]["net.received"].Value != 33 || nics["vmnic0"]["net.errors_rx"].Value != 4 {
		t.Errorf("nic routing %+v", nics)
	}
	managed := perfMetrics([]perfSample{{"cpu.demand.average", "", 250}, {"mem.active.average", "", 2048}, {"mem.vmmemctl.average", "", 512}, {"mem.swapped.average", "", 0}}, managedVMPerf)[""]
	for name, want := range map[string]float64{"cpu.demand": 250e6, "memory.used": 2048 * 1024, "memory.ballooned": 512 * 1024, "memory.swapped": 0} {
		if m, ok := managed[name]; !ok || m.Value != want {
			t.Errorf("managed %s = %+v, want %v", name, m, want)
		}
	}
	if standalone := perfMetrics([]perfSample{{"cpu.demand.average", "", 250}, {"mem.active.average", "", 2048}}, vmPerf)[""]; len(standalone) != 0 {
		t.Errorf("standalone vm counters %+v", standalone)
	}
	swap := perfMetrics([]perfSample{{"mem.swapused.average", "", 2048}}, hostPerf)[""]["memory.swap_used"]
	if swap.Value != 2048*1024 || swap.Unit != "By" {
		t.Errorf("swap %+v", swap)
	}
}

func TestApplyHostSamplesRoutesNICAndDatastoreInstances(t *testing.T) {
	ref := types.ManagedObjectReference{Type: "HostSystem", Value: "ha-host"}
	host := &hostmonitor.Record{Attributes: map[string]any{}, Metrics: map[string]hostmonitor.Metric{}}
	nic := &hostmonitor.Record{Metrics: map[string]hostmonitor.Metric{}}
	ds := &hostmonitor.Record{Attributes: map[string]any{}, Metrics: map[string]hostmonitor.Metric{}}
	stores := map[string][]map[string]hostmonitor.Metric{}
	plan := perfPlan{nics: map[string]*hostmonitor.Record{"ha-host\x00vmnic0": nic}, datastores: map[string]*hostmonitor.Record{"5f-uuid": ds}}
	applyHostSamples(perfTarget{ref, host}, []perfSample{
		{"disk.kernelLatency.average", "", 2}, {"disk.totalLatency.average", "", 3},
		{"net.transmitted.average", "vmnic0", 9}, {"net.transmitted.average", "vmnic7", 1},
		{"datastore.totalReadLatency.average", "5f-uuid", 4}, {"datastore.totalWriteLatency.average", "5f-uuid", 8}, {"datastore.totalWriteLatency.average", "other", 1},
		{"cpu.usage.average", "10", 5000}, {"cpu.usage.average", "2", 2500}, {"mem.state.latest", "", 1}, {"mem.consumed.average", "", 4},
	}, 9, plan, stores)
	applyDatastoreSamples(plan, stores)
	if host.Metrics["disk.kernel_latency"].Value != 2 || host.Metrics["disk.latency"].Value != 3 || host.Metrics["perf.memory.consumed"].Value != 4096 || host.Metrics["perf.memory.state"].Value != 1 {
		t.Errorf("host %+v", host.Metrics)
	}
	if host.Attributes["perf_window_seconds"] != 180 || host.Attributes["perf_sample_count"] != 9 {
		t.Errorf("window %+v", host.Attributes)
	}
	if cores, _ := host.Attributes["core_usage"].([]any); len(cores) != 2 || cores[0].(map[string]any)["core"] != "2" || cores[1].(map[string]any)["usage"] != 0.5 {
		t.Errorf("cores %+v", host.Attributes["core_usage"])
	}
	if nic.Metrics["net.transmitted"].Value != 9 || len(nic.Metrics) != 1 {
		t.Errorf("nic %+v", nic.Metrics)
	}
	if ds.Metrics["latency.read"].Value != 4 || ds.Metrics["latency.write"].Value != 8 {
		t.Errorf("datastore %+v", ds.Metrics)
	}
}

func TestUplinkCountsArePerSecondOverEachHostsWindow(t *testing.T) {
	v := newVCenterInventory(hostmonitor.Target{ID: "vc"}, types.AboutInfo{})
	for i, window := range []int{300, 60} {
		h := newRecord(fmt.Sprintf("host-%d", i), "hypervisor_host")
		h.Attributes["connection_state"], h.Attributes["perf_window_seconds"] = "connected", window
		nic := newRecord(h.ID+":nic:vmnic0", "physical_nic")
		nic.Attributes["host"] = h.ID
		nic.Metrics["net.received"], nic.Metrics["net.dropped_rx"] = gauge(100, "KiBy/s"), gauge(600, "{packet}")
		v.hosts, v.nics = append(v.hosts, &h), append(v.nics, &nic)
	}
	row, ok := v.uplinks()
	if !ok || row.Metrics["dropped_rx"].Value != 600.0/300+600.0/60 || row.Metrics["received"].Value != 200 || row.Metrics["received"].Unit != "KiBy/s" {
		t.Fatalf("uplinks %+v", row.Metrics)
	}

	// A host that reported only NIC series still records the window those series cover.
	h := newRecord("host-nic-only", "hypervisor_host")
	h.Attributes["connection_state"] = "connected"
	nic := newRecord(h.ID+":nic:vmnic0", "physical_nic")
	nic.Attributes["host"] = h.ID
	plan := perfPlan{nics: map[string]*hostmonitor.Record{"host-nic-only\x00vmnic0": &nic}}
	applyHostSamples(perfTarget{types.ManagedObjectReference{Type: "HostSystem", Value: "host-nic-only"}, &h},
		[]perfSample{{"net.droppedRx.summation", "vmnic0", 900}}, 15, plan, map[string][]map[string]hostmonitor.Metric{})
	v = newVCenterInventory(hostmonitor.Target{ID: "vc"}, types.AboutInfo{})
	v.hosts, v.nics = []*hostmonitor.Record{&h}, []*hostmonitor.Record{&nic}
	if row, _ := v.uplinks(); h.Attributes["perf_window_seconds"] != 300 || row.Metrics["dropped_rx"].Value != 900.0/300 {
		t.Fatalf("NIC-only host: window %v, uplinks %+v", h.Attributes["perf_window_seconds"], row.Metrics)
	}
}

func TestSnapshotRecordsWalkNestedTreeAndMarkCurrent(t *testing.T) {
	child := types.ManagedObjectReference{Type: "VirtualMachineSnapshot", Value: "snapshot-2"}
	created := time.Date(2026, 3, 4, 5, 6, 7, 0, time.UTC)
	info := types.VirtualMachineSnapshotInfo{CurrentSnapshot: &child, RootSnapshotList: []types.VirtualMachineSnapshotTree{{
		Id: 1, Name: "root", Snapshot: types.ManagedObjectReference{Type: "VirtualMachineSnapshot", Value: "snapshot-1"}, CreateTime: created,
		ChildSnapshotList: []types.VirtualMachineSnapshotTree{{Id: 2, Name: "leaf", Snapshot: child, CreateTime: created, Quiesced: true}}}}}
	vm := newRecord("vsphere:VirtualMachine:vm-1", "virtual_machine")
	vm.Attributes["name"], vm.Attributes["instance_uuid"], vm.Attributes["state"] = "web", "inst-1", "poweredOn"
	content := types.ObjectContent{PropSet: []types.DynamicProperty{{Name: "snapshot", Val: info}}}
	rows, count := snapshotRecords(content, vm)
	if count != 2 || len(rows) != 2 {
		t.Fatalf("count %d", count)
	}
	if rows[0].Attributes["snapshot_name"] != "root" || rows[0].Attributes["snapshot_is_current"] != false || rows[0].Attributes["snapshot_created_at"] != "2026-03-04T05:06:07Z" {
		t.Errorf("root %v", rows[0].Attributes)
	}
	if rows[1].Attributes["snapshot_name"] != "leaf" || rows[1].Attributes["snapshot_is_current"] != true || rows[1].Attributes["snapshot_quiesced"] != true || rows[1].Attributes["vm_instance_uuid"] != "inst-1" {
		t.Errorf("leaf %v", rows[1].Attributes)
	}
	if rows[0].ID == rows[1].ID {
		t.Error("snapshot IDs collide")
	}
	if rows, count = snapshotRecords(types.ObjectContent{}, vm); rows != nil || count != 0 {
		t.Error("a VM without the snapshot property has no snapshots")
	}
}

func TestHostConfigRecordsDetails(t *testing.T) {
	disk := true
	host := newRecord("vsphere:HostSystem:ha-host", "hypervisor_host")
	content := types.ObjectContent{PropSet: []types.DynamicProperty{
		{Name: "config.network.dnsConfig", Val: types.HostDnsConfig{HostName: "esx1", DomainName: "corp"}},
		{Name: "config.network.pnic", Val: types.ArrayOfPhysicalNic{PhysicalNic: []types.PhysicalNic{{Device: "vmnic0"}, {Device: "vmnic1", LinkSpeed: &types.PhysicalNicLinkInfo{SpeedMb: 25000}}}}},
		{Name: "config.network.vnic", Val: types.ArrayOfHostVirtualNic{HostVirtualNic: []types.HostVirtualNic{{Device: "vmk1", Spec: types.HostVirtualNicSpec{Ip: &types.HostIpConfig{Dhcp: true}, Mtu: 9000}}}}},
		{Name: "config.storageDevice.hostBusAdapter", Val: types.ArrayOfHostHostBusAdapter{HostHostBusAdapter: []types.BaseHostHostBusAdapter{
			&types.HostFibreChannelHba{HostHostBusAdapter: types.HostHostBusAdapter{Device: "vmhba2", Status: "online"}, PortWorldWideName: 0x2000000000000abc}}}},
		{Name: "config.storageDevice.scsiLun", Val: types.ArrayOfScsiLun{ScsiLun: []types.BaseScsiLun{
			&types.HostScsiDisk{ScsiLun: types.ScsiLun{Key: "key-1", CanonicalName: "naa.1", Vendor: "DELL    ", OperationalState: []string{"ok"}}, Ssd: &disk}}}},
		{Name: "config.storageDevice.multipathInfo", Val: types.HostMultipathInfo{Lun: []types.HostMultipathInfoLogicalUnit{{Id: "x", Lun: "key-1", Path: []types.HostMultipathInfoPath{
			{Name: "p1", PathState: "active", Adapter: "ad", Transport: &types.HostFibreChannelTargetTransport{}}, {Name: "p2", PathState: "dead", Adapter: "ad"}}}}}},
	}}
	rows := hostConfigRecords(content, host)
	if host.Attributes["hostname"] != "esx1" || host.Attributes["domain"] != "corp" {
		t.Errorf("dns %v", host.Attributes)
	}
	get := func(id string) hostmonitor.Record { return byID(t, rows, "vsphere:HostSystem:ha-host:"+id) }
	if n := get("nic:vmnic0"); n.Metrics["link_up"].Value != 0 || len(n.Metrics) != 1 {
		t.Errorf("down nic reports a speed: %+v", n)
	}
	if n := get("nic:vmnic1"); n.Metrics["speed"].Value != 25000 || n.Attributes["duplex"] != "half" {
		t.Errorf("up nic %+v", n)
	}
	if v := get("vmk:vmk1"); v.Attributes["addressing"] != "dhcp" || v.Metrics["mtu"].Value != 9000 {
		t.Errorf("vmk %+v", v)
	}
	if h := get("hba:vmhba2"); h.Attributes["wwn"] != "2000000000000abc" || h.Attributes["hba_type"] != "HostFibreChannelHba" || h.Metrics["online"].Value != 1 {
		t.Errorf("hba %+v", h)
	}
	if l := get("lun:naa.1"); l.Attributes["vendor"] != "DELL" || l.Attributes["ssd"] != true || l.Metrics["ok"].Value != 1 {
		t.Errorf("lun %+v", l)
	}
	mp := get("multipath:naa.1")
	paths := mp.Attributes["paths"].([]any)
	if mp.Metrics["active_paths"].Value != 1 || mp.Metrics["total_paths"].Value != 2 || paths[0].(map[string]any)["transport"] != "fc" {
		t.Errorf("multipath %+v", mp)
	}
	if _, ok := paths[1].(map[string]any)["transport"]; ok {
		t.Error("transport guessed for a path that reported none")
	}
}

func TestRequiredMissingToleratesOnlyOptionalProperties(t *testing.T) {
	missing := func(paths ...string) types.ObjectContent {
		c := types.ObjectContent{}
		for _, p := range paths {
			c.MissingSet = append(c.MissingSet, types.MissingProperty{Path: p})
		}
		return c
	}
	if requiredMissing(missing("config.storageDevice.scsiLun", "snapshot", "vm", "guest.toolsVersion")) {
		t.Error("optional properties failed the collection")
	}
	if !requiredMissing(missing("config.storageDevice.scsiLun", "summary")) {
		t.Error("missing summary accepted")
	}
}

func TestUUIDFromURLAndTransportAlias(t *testing.T) {
	for in, want := range map[string]string{"ds:///vmfs/volumes/5f1e-abc/": "5f1e-abc", "/vmfs/volumes/5f1e-abc": "5f1e-abc", "": "", "abc": "abc"} {
		if got := uuidFromURL(in); got != want {
			t.Errorf("uuidFromURL(%q) = %q, want %q", in, got, want)
		}
	}
	for in, want := range map[string]string{"HostSerialAttachedTargetTransport": "sas", "HostInternetScsiTargetTransport": "iscsi", "HostFibreChannelOverEthernetTargetTransport": "fcoe", "HostFibreChannelTargetTransport": "fc", "HostPCIeTargetTransport": "pcie"} {
		if got := transportAlias(in); got != want {
			t.Errorf("transportAlias(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestQueryPerformanceBatchesAndCapsVMs(t *testing.T) {
	server, _, _ := simulatedVSphere(t)
	ctx := context.Background()
	client, err := govmomi.NewClient(ctx, server.URL, true)
	if err != nil {
		t.Fatal(err)
	}
	finder := find.NewFinder(client.Client)
	dc, err := finder.DefaultDatacenter(ctx)
	if err != nil {
		t.Fatal(err)
	}
	finder.SetDatacenter(dc)
	vm, err := finder.VirtualMachine(ctx, "DC0_H0_VM0")
	if err != nil {
		t.Fatal(err)
	}
	var plan perfPlan
	rows := make([]*hostmonitor.Record, maxPerfVMs+20)
	for i := range rows {
		rows[i] = &hostmonitor.Record{Metrics: map[string]hostmonitor.Metric{}}
		plan.vms = append(plan.vms, perfTarget{vm.Reference(), rows[i]})
	}
	if err = queryPerformance(ctx, client.Client, plan); err == nil {
		t.Fatal("a VM list over the cap reported complete collection")
	}
	for i, row := range rows {
		_, got := row.Metrics["cpu.usage"]
		if got != (i < maxPerfVMs) {
			t.Fatalf("row %d has cpu.usage=%v, cap is %d", i, got, maxPerfVMs)
		}
	}
}

func TestCollectVCenterInventoryAndSessionReuse(t *testing.T) {
	resetSessions(t)
	_, req, creds := simulatedVSphere(t)
	req.Target.ID = "vc1"
	req.Target.ExcludeDevices = []string{"DC0_C0_H2"}
	collector := Builtin(nil, creds)
	out, err := collector.Collect(context.Background(), req)
	if err != nil {
		t.Fatal(err)
	}
	center := byID(t, out.Records, "vsphere:vcenter")
	if center.Attributes["api_type"] != "VirtualCenter" || center.Metrics["host.count"].Value != 4 || center.Metrics["cluster.count"].Value != 1 || center.Metrics["datacenter.count"].Value != 1 {
		t.Fatalf("vcenter record %+v", center)
	}
	cluster := firstOfKind(t, out.Records, "cluster")
	if cluster.Metrics["host.connected_count"].Value != 3 || cluster.Metrics["drs.enabled"].Value != 1 {
		t.Fatalf("cluster record %+v", cluster)
	}
	collections := map[string]string{}
	for _, r := range out.Records {
		if r.Attributes["kind"] == "hypervisor_host" {
			if r.Attributes["owner"] != "vcenter" || r.Attributes["datacenter"] != "DC0" {
				t.Fatalf("host placement %+v", r.Attributes)
			}
			collections[attrText(r, "name")] = attrText(r, "collection")
		}
	}
	if collections["DC0_C0_H2"] != "excluded" || collections["DC0_C0_H0"] != "success" {
		t.Fatalf("host collections %v", collections)
	}
	firstOfKind(t, out.Records, "vcenter_tasks")
	var cursor vcenterCursor
	if err := json.Unmarshal(out.Cursor, &cursor); err != nil || cursor.TaskTime.IsZero() {
		t.Fatalf("cursor %s: %v", out.Cursor, err)
	}

	sessions.Lock()
	var kept []keptSession
	for _, s := range sessions.byKey {
		kept = append(kept, s)
	}
	sessions.Unlock()
	if len(kept) != 1 {
		t.Fatalf("%d sessions kept, want 1", len(kept))
	}
	req.Cursor = out.Cursor
	if _, err := collector.Collect(context.Background(), req); err != nil {
		t.Fatal(err)
	}
	sessions.Lock()
	defer sessions.Unlock()
	for _, s := range sessions.byKey {
		if s.client != kept[0].client {
			t.Fatal("the second poll logged in again instead of reusing the session")
		}
	}
}

func TestApplianceRecords(t *testing.T) {
	mux := http.NewServeMux()
	reply := func(path string, body any) {
		mux.HandleFunc(path, func(w http.ResponseWriter, r *http.Request) {
			if r.Header.Get("vmware-api-session-id") != "token" {
				w.WriteHeader(http.StatusUnauthorized)
				return
			}
			_ = json.NewEncoder(w).Encode(body)
		})
	}
	mux.HandleFunc("POST /api/session", func(w http.ResponseWriter, r *http.Request) {
		if user, password, ok := r.BasicAuth(); !ok || user != "admin" || password != "secret" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		_ = json.NewEncoder(w).Encode("token")
	})
	reply("GET /api/appliance/system/uptime", 3600.7)
	reply("GET /api/vcenter/services", map[string]any{
		"vpxd":          map[string]string{"state": "STARTED", "health": "HEALTHY", "startup_type": "AUTOMATIC"},
		"vsphere-ui":    map[string]string{"state": "STOPPED", "startup_type": "AUTOMATIC"},
		"vmware-imgbld": map[string]string{"state": "STOPPED", "startup_type": "MANUAL"},
	})
	reply("GET /api/appliance/monitoring", []applianceItem{
		{ID: "cpu.util", Units: "com.vmware.applmgmt.mon.unit.percent"},
		{ID: "mem.total", Units: "com.vmware.applmgmt.mon.unit.kb"},
		{ID: "mem.usage", Units: "com.vmware.applmgmt.mon.unit.kb"},
		{ID: "storage.totalsize.filesystem.root", Units: "com.vmware.applmgmt.mon.unit.kb", Instance: "/"},
		{ID: "storage.used.filesystem.root", Units: "com.vmware.applmgmt.mon.unit.kb", Instance: "/"},
		{ID: "storage.used.directory.seat", Units: "com.vmware.applmgmt.mon.unit.kb"},
		{ID: "net.rx.activity.eth0", Units: "com.vmware.applmgmt.mon.unit.kb_per_sec"},
		{ID: "net.tx.activity.eth0", Units: "com.vmware.applmgmt.mon.unit.kb_per_sec"},
	})
	mux.HandleFunc("GET /api/appliance/monitoring/query", func(w http.ResponseWriter, r *http.Request) {
		if names := r.URL.Query()["names"]; len(names) != 7 || slices.Contains(names, "storage.used.directory.seat") || r.URL.Query().Get("interval") != "MINUTES5" {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		_ = json.NewEncoder(w).Encode([]map[string]any{
			{"name": "cpu.util", "data": []any{"10", "25.5", ""}},
			{"name": "mem.total", "data": []any{1024 * 1024}},
			{"name": "mem.usage", "data": []any{256 * 1024}},
			{"name": "storage.totalsize.filesystem.root", "data": []any{100}},
			{"name": "storage.used.filesystem.root", "data": []any{40}},
			{"name": "net.rx.activity.eth0", "data": []any{12.5}},
			{"name": "net.tx.activity.eth0", "data": []any{2.5}},
		})
	})
	reply("GET /api/appliance/networking/interfaces", []map[string]any{{"name": "nic0", "mac": "00:50:56:AA:BB:CC", "ipv4": map[string]string{"address": "10.0.0.5"}}})
	reply("GET /api/appliance/networking/dns/hostname", "vcsa.example.test")
	server := httptest.NewTLSServer(mux)
	defer server.Close()
	endpoint, _ := url.Parse(server.URL + "/sdk")
	vc := newVCenterInventory(hostmonitor.Target{ID: "vc1", Address: "10.0.0.5"}, types.AboutInfo{ApiType: "VirtualCenter"})
	vms := []*hostmonitor.Record{
		{ID: "vm-1", Attributes: map[string]any{"kind": "virtual_machine", "moref": "vm-1", "guest_ip": "10.0.0.5"}, Metrics: map[string]hostmonitor.Metric{"disk.read": gauge(4, "KiBy/s")}},
		{ID: "vm-2", Attributes: map[string]any{"kind": "virtual_machine", "moref": "vm-2", "guest_ip": "10.0.0.6"}, Metrics: map[string]hostmonitor.Metric{}},
	}
	key := "appliance-test"
	defer func() {
		applianceSessions.Lock()
		delete(applianceSessions.byKey, key)
		applianceSessions.Unlock()
	}()
	out := vc.applianceRecords(context.Background(), &vim25.Client{Client: soap.NewClient(endpoint, true)}, key, url.UserPassword("admin", "secret"), vms)
	if len(out) == 0 || out[0].Attributes["kind"] != "appliance" {
		t.Fatalf("records %+v", out)
	}
	center := out[0]
	for name, want := range map[string]float64{"uptime": 3600, "cpu_percent": 25.5, "memory_total": 1 << 30, "memory_used": 1 << 28, "memory_used_percent": 25, "disk.read": 4} {
		if got := center.Metrics[name].Value; got != want {
			t.Errorf("%s = %v, want %v", name, got, want)
		}
	}
	if center.Attributes["mac"] != "00:50:56:aa:bb:cc" || center.Attributes["vm_moref"] != "vm-1" || center.Attributes["hostname"] != "vcsa.example.test" {
		t.Fatalf("appliance identity %+v", center.Attributes)
	}
	kinds := map[string]int{}
	for _, r := range out[1:] {
		kinds[attrText(r, "kind")]++
	}
	if kinds["appliance_service"] != 3 || kinds["appliance_filesystem"] != 1 || kinds["appliance_nic"] != 1 {
		t.Fatalf("record kinds %v", kinds)
	}
	fs := byID(t, out, "vsphere:filesystem:root")
	if fs.Attributes["mountpoint"] != "/" || fs.Metrics["total"].Value != 100*1024 || fs.Metrics["used"].Value != 40*1024 {
		t.Fatalf("filesystem %+v", fs)
	}
	if nic := byID(t, out, "vsphere:nic:eth0"); nic.Metrics["rx_bytes"].Value != 12.5 || nic.Metrics["tx_bytes"].Value != 2.5 {
		t.Fatalf("nic %+v", nic)
	}
	applianceSessions.Lock()
	kept := applianceSessions.byKey[key]
	applianceSessions.Unlock()
	if kept.id != "token" || !kept.api {
		t.Fatalf("appliance session not kept: %+v", kept)
	}

	vc.guests(append(vms, &hostmonitor.Record{ID: "vm-3", Attributes: map[string]any{"kind": "virtual_machine", "moref": "vm-3", "guest_ip": "10.0.0.7", "instance_uuid": "u-3",
		"state": "poweredOn", "tools_status": "guestToolsRunning", "guest_family": "linuxGuest"}}), out)
	guests := GuestVMs()
	if len(guests) != 1 || guests[0].InstanceUUID != "u-3" || !slices.Equal(guests[0].IPs, []string{"10.0.0.7"}) {
		t.Fatalf("guests %+v", guests)
	}
}

func TestApplianceServicesLegacyList(t *testing.T) {
	out := applianceServices(json.RawMessage(`[{"key":"vpxd","value":{"state":"STARTED","startup_type":"AUTOMATIC"}}]`))
	if len(out) != 1 || out[0].Attributes["name"] != "vpxd" || out[0].Metrics["up"].Value != 1 {
		t.Fatalf("services %+v", out)
	}
}

func TestVSphereCertificateValidationSetting(t *testing.T) {
	_, req, creds := simulatedVSphere(t)
	untrusted := credentialsFunc(func(ctx context.Context, ref string) (transport.Credential, error) {
		c, err := creds(ctx, ref)
		c.TLSCAFile = ""
		return c, err
	})
	if _, err := Builtin(nil, untrusted).Collect(context.Background(), req); err == nil {
		t.Fatal("an untrusted certificate must fail with full validation")
	}
	req.Target.VSphereSkipVerify = true
	out, err := Builtin(nil, untrusted).Collect(context.Background(), req)
	if err != nil {
		t.Fatalf("certificate_validation none: %v", err)
	}
	if out.Records[0].Attributes["kind"] != "vcenter" {
		t.Fatalf("the vCenter record must lead, got %v", out.Records[0].Attributes["kind"])
	}
}

// resetSessions forgets the kept SOAP sessions and the appliance SSH state other tests leave.
func resetSessions(t *testing.T) {
	t.Helper()
	reset := func() {
		sessions.Lock()
		clear(sessions.byKey)
		sessions.Unlock()
		applianceSSHState.Lock()
		clear(applianceSSHState.delivery)
		clear(applianceSSHState.lastDetail)
		clear(applianceSSHState.services)
		applianceSSHState.Unlock()
	}
	reset()
	t.Cleanup(reset)
}

func resetOwners(t *testing.T) {
	t.Helper()
	reset := func() {
		vsphereOwners.Lock()
		vsphereOwners.ownership = ownership{Kinds: map[string]string{}, Hosts: map[string][]string{}}
		clear(vsphereOwners.done)
		vsphereOwners.Unlock()
	}
	reset()
	t.Cleanup(reset)
}

func TestManagedESXiHostIsLeftToItsVCenter(t *testing.T) {
	server, req, creds := simulatedVSphere(t)
	req.Target.ID = "vc"
	if _, err := Builtin(nil, creds).Collect(context.Background(), req); err != nil {
		t.Fatal(err)
	}
	vsphereOwners.Lock()
	owned, kind := slices.Clone(vsphereOwners.Hosts["vc"]), vsphereOwners.Kinds["vc"]
	vsphereOwners.Unlock()
	if kind != "vcenter" || !slices.Contains(owned, "dc0_c0_h0") || slices.Contains(owned, "localhost") {
		t.Fatalf("ownership %s %v", kind, owned)
	}

	// Imported or configured, a managed host is never signed in to.
	logins := 0
	counting := credentialsFunc(func(ctx context.Context, ref string) (transport.Credential, error) {
		logins++
		return creds(ctx, ref)
	})
	esxi := req
	esxi.Target.ID, esxi.Target.Address, esxi.Target.VSpherePeers = "esxi", "DC0_C0_H0.invalid", []string{"vc"}
	if _, err := Builtin(nil, counting).Collect(context.Background(), esxi); !errors.Is(err, hostmonitor.ErrVCenterManaged) || logins != 0 {
		t.Fatalf("managed host: %v after %d logins", err, logins)
	}

	// An unreachable vCenter keeps what it owns: no direct fallback.
	server.Close()
	if _, err := Builtin(nil, creds).Collect(context.Background(), req); err == nil {
		t.Fatal("the closed vCenter answered")
	}
	if _, err := Builtin(nil, counting).Collect(context.Background(), esxi); !errors.Is(err, hostmonitor.ErrVCenterManaged) || logins != 0 {
		t.Fatalf("during the vCenter outage: %v after %d logins", err, logins)
	}

	// A restart keeps ownership; a vCenter removed from monitoring gives its hosts up.
	saved := saveOwnership()
	resetOwners(t)
	restoreOwnership(saved, []string{"vc", "esxi"})
	if VCenterOwner("dc0_c0_h0") != "vc" {
		t.Fatal("ownership lost across a restart")
	}
	restoreOwnership(saved, []string{"esxi"})
	if VCenterOwner("dc0_c0_h0") != "" {
		t.Fatal("a removed vCenter still owns its hosts")
	}

	// A later inventory without the host hands it back to direct collection.
	restoreOwnership(saved, []string{"vc", "esxi"})
	recordOwnership("vc", slices.DeleteFunc(owned, func(n string) bool { return n == "dc0_c0_h0" }))
	if _, err := Builtin(nil, counting).Collect(context.Background(), esxi); err == nil || errors.Is(err, hostmonitor.ErrVCenterManaged) || logins == 0 {
		t.Fatalf("a host the vCenter no longer lists: %v after %d logins", err, logins)
	}
}

func TestESXiWaitsForAPeerThatMayBeItsVCenter(t *testing.T) {
	resetOwners(t)
	esxi := hostmonitor.Target{ID: "esxi", Address: "10.0.0.5", VSpherePeers: []string{"vc", "other"}}
	about := types.AboutInfo{ApiType: "HostAgent"}
	recordOwnership("other", nil)
	ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel()
	if err := admitVSphere(ctx, esxi, about); !errors.Is(err, hostmonitor.ErrVCenterPending) {
		t.Fatalf("unreported peer: %v", err)
	}
	if vsphereOwners.Kinds["esxi"] != "esxi" {
		t.Fatalf("kinds %v", vsphereOwners.Kinds)
	}
	go func() {
		time.Sleep(20 * time.Millisecond)
		recordOwnership("vc", []string{"10.0.0.5"})
	}()
	if err := admitVSphere(context.Background(), esxi, about); !errors.Is(err, hostmonitor.ErrVCenterManaged) {
		t.Fatalf("after the vCenter reported: %v", err)
	}
	recordOwnership("vc", []string{"10.0.0.6"})
	if err := admitVSphere(context.Background(), esxi, about); err != nil {
		t.Fatalf("not managed: %v", err)
	}
	// A peer that failed before ever reporting no longer holds the host back.
	vsphereOwners.Lock()
	delete(vsphereOwners.Hosts, "vc")
	vsphereOwners.done["vc"] = true
	vsphereOwners.Unlock()
	if err := admitVSphere(context.Background(), esxi, about); err != nil {
		t.Fatalf("failed peer: %v", err)
	}
	// A vCenter never waits, and a localhost name matches nothing.
	if err := admitVSphere(context.Background(), hostmonitor.Target{ID: "vc2", VSpherePeers: []string{"unknown"}}, types.AboutInfo{ApiType: "VirtualCenter"}); err != nil {
		t.Fatalf("vCenter: %v", err)
	}
	recordOwnership("vc", []string{"localhost"})
	if VCenterOwner("localhost") != "" {
		t.Fatal("localhost matched a managed host")
	}
}

func TestStandaloneESXiCollectedDirectly(t *testing.T) {
	resetOwners(t)
	resetSessions(t)
	password, _ := simulator.DefaultLogin.Password()
	creds := credentialsFunc(func(context.Context, string) (transport.Credential, error) {
		return transport.Credential{Username: simulator.DefaultLogin.Username(), Password: password}, nil
	})
	req := request("")
	req.Target.ID, req.Target.Transport, req.Target.OS, req.Target.Address = "esx", "vsphere", "esxi", vsphereEndpoint(t, simulator.ESX())
	req.Target.CredentialRefs, req.Target.VSphereSkipVerify, req.MaxRecords = []string{"test"}, true, 4000
	recordOwnership("vc", []string{"10.9.9.9"})
	out, err := Builtin(nil, creds).Collect(context.Background(), req)
	if err != nil {
		t.Fatal(err)
	}
	host := firstOfKind(t, out.Records, "hypervisor_host")
	vsphereOwners.Lock()
	kind, owners := vsphereOwners.Kinds["esx"], len(vsphereOwners.Hosts)
	vsphereOwners.Unlock()
	if attrText(host, "version") == "" || kind != "esxi" || owners != 1 || host.Attributes["perf_sample_count"] != 1 {
		t.Fatalf("version %q, kind %q, %d owners, perf samples %v", attrText(host, "version"), kind, owners, host.Attributes["perf_sample_count"])
	}
	sessions.Lock()
	kept := len(sessions.byKey)
	sessions.Unlock()
	if kept != 0 {
		t.Fatal("a standalone host's session was kept; it is logged out after every poll")
	}
	for _, r := range out.Records {
		if r.Attributes["kind"] == "vcenter" {
			t.Fatal("a standalone host produced vCenter records")
		}
	}
}

func applianceRows() []hostmonitor.Record {
	center := newRecord("vsphere:appliance", "appliance")
	center.Metrics["cpu_percent"] = gauge(12, "percent")
	center.Metrics["disk.read"] = gauge(5, "KiBy/s")
	rows := []hostmonitor.Record{center}
	for id, state := range map[string]string{"vpxd": "STARTED", "vsphere-ui": "STARTED", "sts": "STOPPED"} {
		r := newRecord("vsphere:service:"+id, "appliance_service")
		r.Attributes["name"], r.Attributes["state"] = id, state
		rows = append(rows, r)
	}
	nic := newRecord("vsphere:nic:eth0", "appliance_nic")
	nic.Metrics["rx_bytes"] = gauge(3, "KiBy/s")
	return append(rows, nic)
}

const probeOutput = `banner line
CEBURU_APPLIANCE:{"cpu_percent":40,"memory_total":1000,"memory_used":250,"swap_total":200,"swap_used":50,"uptime":7200,"kernel":"5.10","logical_processors":4,` +
	`"load":[0.5,0.4,0.3],"restart_window_hours":48,"usage_per_core":[{"cpu":"0","usage":10}],"thread_count":300,"logged_in_users":["root"],` +
	`"filesystems":[{"device":"/dev/sda3","mountpoint":"/","type":"ext3","total":100,"used":40,"free":50}],` +
	`"disks":[{"name":"sda","read_bytes_per_sec":10,"write_bytes_per_sec":20,"io_utilization_percent":7,"iops":3}],` +
	`"interfaces":[{"name":"eth0","mac":"00:50:56:AA:BB:CC","ipv4":"10.0.0.2","in_octets":100,"out_octets":200,"in_errors":1,"out_errors":0,"in_kbps":8,"out_kbps":4,"in_errors_per_min":2,"out_errors_per_min":0}],` +
	`"processes":[{"pid":10,"ppid":1,"state":"S","name":"vpxd","memory_bytes":500,"memory_percent":5,"thread_count":20,"cpu_percent":3}],` +
	`"units":{"vsphere-ui":{"pid":0,"account":"vsphere-ui","display_name":"vSphere Client","restarts":2,"counters_available":false},` +
	`"vpxd":{"pid":11,"account":"root","display_name":"VMware vCenter Server","restarts":9,"counters_available":true,"cpu_percent":1}},` +
	`"vmon":{"vpxd":{"pid":10,"account":"vpxd","counters_available":true,"cpu_percent":3,"memory_bytes":500,"memory_percent":5,"read_bytes_per_sec":1,"write_bytes_per_sec":2},` +
	`"sts":{"pid":0,"account":"sts-user","counters_available":false}},"vmon_complete":true}
`

func serviceRow(rows []hostmonitor.Record, id string) hostmonitor.Record {
	for _, r := range rows {
		if r.Attributes["name"] == id {
			return r
		}
	}
	return hostmonitor.Record{}
}

func TestApplianceSSHDeliveryMergeAndProcessCache(t *testing.T) {
	resetSessions(t)
	executor := &fakeExecutor{run: func(c transport.Command) ([]byte, error) {
		if c.Raw {
			return nil, transport.ErrCommand // a bash login shell has no "shell" command
		}
		if !strings.Contains(c.Args[3], `REQUEST = json.loads(`) || !strings.Contains(c.Args[3], `\"vpxd\"`) {
			t.Errorf("probe request not embedded: %.200s", c.Args[3])
		}
		return []byte(probeOutput), nil
	}}
	vc := newVCenterInventory(hostmonitor.Target{ID: "vc", Address: "vcsa.example.test", ApplianceCredentialRefs: []string{"linux1"}}, types.AboutInfo{InstanceUuid: "U-1", OsType: "linux-x64"})
	rows := applianceRows()
	extra := vc.applianceSSH(context.Background(), executor, rows, 3*time.Minute)
	if len(executor.calls) != 2 || executor.calls[0].Program != applianceShellCommand || !executor.calls[0].Raw || executor.calls[1].Program != "sh" {
		t.Fatalf("deliveries %+v", executor.calls)
	}
	applianceSSHState.Lock()
	remembered := applianceSSHState.delivery["vc"]
	applianceSSHState.Unlock()
	if remembered != "linux_python" {
		t.Fatal("the working delivery was not remembered")
	}
	center := rows[0]
	if center.Metrics["cpu_percent"].Value != 12 || center.Metrics["memory_total"].Value != 1000 || center.Metrics["memory_used_percent"].Value != 25 ||
		center.Metrics["swap_used_percent"].Value != 25 || center.Metrics["uptime"].Value != 7200 || center.Metrics["load_5"].Value != 0.4 || center.Attributes["kernel_version"] != "5.10" {
		t.Fatalf("center %+v", center)
	}
	kinds := map[string]hostmonitor.Record{}
	for _, r := range extra {
		kinds[attrText(r, "kind")] = r
	}
	if d := kinds["appliance_disk"]; d.Attributes["utilization_only"] != true || len(d.Metrics) != 1 {
		t.Fatalf("API disk I/O known: only utilization may come from SSH, got %+v", d)
	}
	if n := kinds["appliance_interface"]; n.Attributes["counters_only"] != true || n.Metrics["in_kbps"] != (hostmonitor.Metric{}) || n.Attributes["mac"] != "00:50:56:aa:bb:cc" {
		t.Fatalf("API rates known: only counters may come from SSH, got %+v", n)
	}
	if kinds["appliance_filesystem"].Attributes["mountpoint"] != "/" || kinds["appliance_process"].Attributes["pid"] != 10 {
		t.Fatalf("records %+v", kinds)
	}
	vpxd, ui, sts := serviceRow(rows, "vpxd"), serviceRow(rows, "vsphere-ui"), serviceRow(rows, "sts")
	if vpxd.Attributes["pid"] != 10 || vpxd.Attributes["account"] != "vpxd" || vpxd.Metrics["memory_bytes"].Value != 500 || vpxd.Attributes["display_name"] != "VMware vCenter Server" {
		t.Fatalf("vMon row wins: %+v", vpxd)
	}
	if _, ok := vpxd.Metrics["failure_frequency"]; ok {
		t.Fatal("a vMon-managed service has no systemd failure history")
	}
	if ui.Attributes["pid"] != nil || ui.Metrics["failure_frequency"].Value != 1 || ui.Attributes["display_name"] != "vSphere Client" {
		t.Fatalf("unit without PID: failure frequency only, got %+v", ui)
	}
	if sts.Attributes["account"] != "sts-user" || sts.Attributes["pid"] != nil {
		t.Fatalf("vMon account only: %+v", sts)
	}

	// The next, non-detail cycle: the REST rows carry the cached PID and account.
	rows = applianceRows()
	vc.applianceSSH(context.Background(), &fakeExecutor{run: func(transport.Command) ([]byte, error) { return nil, transport.ErrCommand }}, rows, 3*time.Minute)
	if vpxd := serviceRow(rows, "vpxd"); vpxd.Attributes["pid"] != 10 || vpxd.Attributes["account"] != "vpxd" {
		t.Fatalf("cached process info not carried: %+v", vpxd.Attributes)
	}
	// A detail cycle without a fresh reading drops the cache.
	applianceSSHState.Lock()
	applianceSSHState.lastDetail["vc"] = time.Now().Add(-time.Hour)
	applianceSSHState.Unlock()
	rows = applianceRows()
	vc.applianceSSH(context.Background(), &fakeExecutor{run: func(transport.Command) ([]byte, error) { return nil, transport.ErrCommand }}, rows, 3*time.Minute)
	applianceSSHState.Lock()
	_, kept := applianceSSHState.services["uuid:u-1"]
	applianceSSHState.Unlock()
	if kept || serviceRow(rows, "vpxd").Attributes["pid"] != nil {
		t.Fatal("a failed detail run must drop the cached process info")
	}
}

func TestCarryServiceProcessClearsStoppedPID(t *testing.T) {
	resetSessions(t)
	row := func(state string) []hostmonitor.Record {
		r := newRecord("vsphere:service:vpxd", "appliance_service")
		r.Attributes["name"], r.Attributes["state"] = "vpxd", state
		return []hostmonitor.Record{r}
	}
	fresh := row("STARTED")
	fresh[0].Attributes["pid"], fresh[0].Attributes["account"] = 42, "vpxd"
	carryServiceProcess(fresh, "k", true, true, time.Hour)
	stopped := row("STOPPED")
	carryServiceProcess(stopped, "k", false, false, time.Hour)
	if stopped[0].Attributes["pid"] != nil || stopped[0].Attributes["account"] != "vpxd" {
		t.Fatalf("stopped %+v", stopped[0].Attributes)
	}
	again := row("STARTED")
	carryServiceProcess(again, "k", false, false, time.Hour)
	if again[0].Attributes["pid"] != nil {
		t.Fatal("a restarted service shows no PID until a fresh detail run reports it")
	}
}

func TestApplianceSSHSkippedForWindowsVCenterAndWithoutCredentials(t *testing.T) {
	executor := &fakeExecutor{run: func(transport.Command) ([]byte, error) { return []byte(probeOutput), nil }}
	for _, vc := range []*vcenterInventory{
		newVCenterInventory(hostmonitor.Target{ID: "w", Address: "vc", ApplianceCredentialRefs: []string{"l"}}, types.AboutInfo{OsType: "win32-x64"}),
		newVCenterInventory(hostmonitor.Target{ID: "n", Address: "vc"}, types.AboutInfo{OsType: "linux-x64"}),
	} {
		vc.applianceSSH(context.Background(), executor, applianceRows(), time.Minute)
	}
	if len(executor.calls) != 0 {
		t.Fatalf("calls %+v", executor.calls)
	}
}

func TestGuestNetworkAndMacFallback(t *testing.T) {
	vm := newRecord("vm", "virtual_machine")
	vm.Attributes["guest_ip"] = "fe80::1"
	guestNetwork(vm, []types.GuestNicInfo{{MacAddress: "00:50:56:01:02:03", IpAddress: []string{"fe80::1", "10.0.0.9"}}, {MacAddress: "00:50:56:0a:0b:0c", IpAddress: []string{"10.0.1.9", "10.0.0.9"}}})
	if ips := attrStrings(vm, "guest_ips"); len(ips) != 2 || ips[0] != "10.0.0.9" || ips[1] != "10.0.1.9" {
		t.Fatalf("guest ips %v", ips)
	}
	if mac := guestMac(vm, "10.0.1.9"); mac != "00:50:56:0a:0b:0c" {
		t.Fatalf("mac of the monitored address: %q", mac)
	}
	if mac := guestMac(vm, "10.9.9.9"); mac != "" {
		t.Fatalf("two usable MACs and no address match must give none, got %q", mac)
	}
}

// fakeLocalAppliance points detection at temporary marker files and listener for the test.
func fakeLocalAppliance(t *testing.T, goos string, markers bool, listener string) {
	t.Helper()
	dir := t.TempDir()
	vpxd, vmon := filepath.Join(dir, "vpxd.cfg"), filepath.Join(dir, "vmon-cli")
	if markers {
		for _, path := range []string{vpxd, vmon} {
			if err := os.WriteFile(path, nil, 0o600); err != nil {
				t.Fatal(err)
			}
		}
	}
	a := &localAppliance
	a.Lock()
	savedGOOS, savedVPXD, savedListener, savedVMon := a.goos, a.vpxd, a.listener, a.vmon
	a.goos, a.vpxd, a.listener, a.vmon = goos, vpxd, listener, []string{filepath.Join(dir, "missing"), vmon}
	a.checked, a.present, a.found = false, false, nil
	a.Unlock()
	t.Cleanup(func() {
		a.Lock()
		a.goos, a.vpxd, a.listener, a.vmon = savedGOOS, savedVPXD, savedListener, savedVMon
		a.checked, a.present, a.found = false, false, nil
		a.Unlock()
	})
}

// vsphereEndpoint serves a simulated ESXi host or vCenter over TLS.
func vsphereEndpoint(t *testing.T, model *simulator.Model) string {
	t.Helper()
	if err := model.Create(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(model.Remove)
	model.Service.TLS = &tls.Config{MinVersion: tls.VersionTLS12}
	server := model.Service.NewServer()
	t.Cleanup(server.Close)
	return server.URL.Host
}

func TestDetectLocalVCenter(t *testing.T) {
	vcenter := vsphereEndpoint(t, simulator.VPX())
	fakeLocalAppliance(t, "linux", true, vcenter)
	found, ok := detectLocalVCenter()
	if !ok || found.Endpoint == "" || !slices.Contains(found.Names, "127.0.0.1") || !slices.Contains(found.Names, "localhost") || localAppliance.found == nil {
		t.Fatalf("vCenter appliance = %+v, %v", found, ok)
	}

	server := httptest.NewTLSServer(http.NotFoundHandler())
	fakeLocalAppliance(t, "linux", true, server.Listener.Addr().String())
	starting, ok := detectLocalVCenter()
	if !ok || starting.Endpoint != "example.com" || starting.Provisional {
		t.Fatalf("while vpxd starts = %+v, %v; want the markers to decide", starting, ok)
	}
	server.Close()
	if again, ok := detectLocalVCenter(); !ok || again.Endpoint != starting.Endpoint || !slices.Equal(again.Names, starting.Names) {
		t.Fatalf("the appliance's identity changed between calls: %+v, then %+v", starting, again)
	}

	// Before the HTTPS listener answers, the identity is provisional and checked again next time.
	down := httptest.NewTLSServer(http.NotFoundHandler())
	down.Close()
	fakeLocalAppliance(t, "linux", true, down.Listener.Addr().String())
	early, ok := detectLocalVCenter()
	if !ok || !early.Provisional || early.Endpoint == "example.com" || localAppliance.found != nil {
		t.Fatalf("before the listener answers = %+v, %v; want a provisional identity that is not kept", early, ok)
	}
	up := httptest.NewTLSServer(http.NotFoundHandler())
	t.Cleanup(up.Close)
	localAppliance.Lock()
	localAppliance.listener = up.Listener.Addr().String()
	localAppliance.Unlock()
	if late, ok := detectLocalVCenter(); !ok || late.Provisional || late.Endpoint != "example.com" || localAppliance.found == nil {
		t.Fatalf("once the listener answers = %+v, %v; want the certificate's name, kept", late, ok)
	}

	for _, c := range []struct {
		name     string
		goos     string
		markers  bool
		listener string
	}{{"ESXi endpoint", "linux", true, vsphereEndpoint(t, simulator.ESX())}, {"Windows", "windows", true, vcenter}, {"no markers", "linux", false, vcenter}} {
		fakeLocalAppliance(t, c.goos, c.markers, c.listener)
		if found, ok := detectLocalVCenter(); ok {
			t.Fatalf("%s detected as an appliance: %+v", c.name, found)
		}
	}
}

const vmonProbeOutput = `CEBURU_APPLIANCE:{"vmon":{"vpxd":{"pid":10,"account":"vpxd","run_state":"STARTED","start_type":"AUTOMATIC","health":"HEALTHY",` +
	`"counters_available":true,"cpu_percent":3,"memory_bytes":500},"vsphere-ui":{"pid":0,"account":"vsphere-ui","run_state":"STOPPED","start_type":"AUTOMATIC"}},"vmon_complete":true}
`

func TestAppliancesOwnVMonNeedsNoLogin(t *testing.T) {
	executor := &fakeExecutor{run: func(transport.Command) ([]byte, error) { return []byte(vmonProbeOutput), nil }}
	req := request("")
	req.Target = hostmonitor.Target{ID: "local", OS: "linux", Transport: "local", Resource: "vcsa.lab", Options: hostmonitor.TargetOptions{Hypervisor: hostmonitor.HypervisorVCenterAppliance}}
	out, err := Builtin(executor, nil).Collect(context.Background(), req)
	if err != nil {
		t.Fatal(err)
	}
	if target := executor.targets[0]; target.Transport != "local" || len(target.CredentialRefs) != 0 || executor.calls[0].Program != "sh" {
		t.Fatalf("probe ran on %+v with %q, want locally without a login", target, executor.calls[0].Program)
	}
	if len(out.Records) != 2 || out.Partial {
		t.Fatalf("records %+v", out)
	}
	vpxd, ui := out.Records[0], out.Records[1]
	if attrText(vpxd, "state") != "STARTED" || attrText(vpxd, "health") != "HEALTHY" || attrText(vpxd, "startup_type") != "AUTOMATIC" ||
		vpxd.Metrics["up"].Value != 1 || vpxd.Attributes["pid"] != 10 || vpxd.Metrics["cpu_percent"].Value != 3 {
		t.Fatalf("vpxd %+v", vpxd)
	}
	if attrText(ui, "state") != "STOPPED" || ui.Metrics["up"].Value != 0 || attrText(ui, "account") != "vsphere-ui" {
		t.Fatalf("vsphere-ui %+v", ui)
	}

	vc := newVCenterInventory(hostmonitor.Target{ID: "vcsa.lab", Address: "vcsa.lab", Resource: "vcsa.lab"}, types.AboutInfo{OsType: "linux-x64"})
	vc.applianceSSH(context.Background(), executor, applianceRows(), time.Minute)
	if len(executor.calls) != 1 {
		t.Fatal("the appliance's own vCenter target ran the probe too")
	}
	if err := admitVSphere(context.Background(), vc.target, types.AboutInfo{ApiType: "HostAgent"}); err == nil {
		t.Fatal("the appliance's endpoint answering as ESXi was accepted")
	}
}

func TestAwaitVCentersUntilTheyReport(t *testing.T) {
	resetOwners(t)
	go func() {
		time.Sleep(50 * time.Millisecond)
		recordOwnership("vc", []string{"10.0.0.4"})
	}()
	started := time.Now()
	AwaitVCenters(context.Background(), []string{"vc"})
	if took := time.Since(started); took > 10*time.Second {
		t.Fatalf("waited %s after the vCenter reported", took)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	AwaitVCenters(ctx, []string{"silent"})
}
