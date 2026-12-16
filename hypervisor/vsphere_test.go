package hypervisor

import (
	"context"
	"crypto/tls"
	"encoding/pem"
	"math"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/vmware/govmomi"
	"github.com/vmware/govmomi/find"
	"github.com/vmware/govmomi/simulator"
	"github.com/vmware/govmomi/vim25/types"

	hostmonitor "github.com/Ceburu-Systems-Inc/ceburu-host-monitor"
	"github.com/Ceburu-Systems-Inc/ceburu-host-monitor/transport"
)

func simulatedVSphere(t *testing.T) (*simulator.Server, hostmonitor.Request, credentialsFunc) {
	t.Helper()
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
	for _, name := range []string{"cpu.usage", "cpu.ready", "net.received", "net.transmitted", "memory.ballooned", "memory.swapped", "cpu.demand", "storage.committed", "storage.uncommitted"} {
		if m, ok := machine.Metrics[name]; !ok || m.Value < 0 {
			t.Errorf("vm metric %s = %+v", name, m)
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
	if out.Records[0].Attributes["kind"] != "hypervisor_host" {
		t.Fatalf("first record %v", out.Records[0].Attributes)
	}
}

func TestPerfMetricsScaleDropMissingAndRouteInstances(t *testing.T) {
	samples := []perfSample{
		{"cpu.usage.average", "", 2035}, {"cpu.ready.summation", "", 150}, {"net.received.average", "", 12},
		{"disk.maxTotalLatency.latest", "", -1}, {"net.received.average", "vmnic0", 33}, {"net.errorsRx.summation", "vmnic0", 4},
		{"net.received.average", "", 0}, {"unrelated.counter.average", "", 9},
	}
	vm := perfMetrics(samples, vmPerf)[""]
	if m := vm["cpu.usage"]; math.Abs(m.Value-20.35) > 1e-9 || m.Unit != "%" {
		t.Errorf("cpu.usage %+v", m)
	}
	if vm["cpu.ready"].Value != 150 || vm["cpu.ready"].Unit != "ms" {
		t.Errorf("cpu.ready %+v", vm["cpu.ready"])
	}
	if _, ok := vm["disk.latency_max"]; ok {
		t.Error("a negative sample was reported as a value")
	}
	if m, ok := vm["net.received"]; !ok || m.Value != 0 {
		t.Errorf("explicit zero lost: %+v", m)
	}
	nics := perfMetrics(samples, nicPerf)
	if len(nics) != 1 || nics["vmnic0"]["net.received"].Value != 33 || nics["vmnic0"]["net.errors_rx"].Value != 4 {
		t.Errorf("nic routing %+v", nics)
	}
	swap := perfMetrics([]perfSample{{"mem.swapused.average", "", 2048}}, hostPerf)[""]["memory.swap_used"]
	if swap.Value != 2048*1024 || swap.Unit != "By" {
		t.Errorf("swap %+v", swap)
	}
}

func TestApplyHostSamplesRoutesNICAndDatastoreInstances(t *testing.T) {
	ref := types.ManagedObjectReference{Type: "HostSystem", Value: "ha-host"}
	host := &hostmonitor.Record{Metrics: map[string]hostmonitor.Metric{}}
	nic := &hostmonitor.Record{Metrics: map[string]hostmonitor.Metric{}}
	ds := &hostmonitor.Record{Metrics: map[string]hostmonitor.Metric{}}
	plan := perfPlan{nics: map[string]*hostmonitor.Record{"ha-host\x00vmnic0": nic}, datastores: map[string]*hostmonitor.Record{"5f-uuid": ds}}
	applyHostSamples(perfTarget{ref, host}, []perfSample{
		{"disk.kernelLatency.average", "", 2}, {"disk.totalLatency.average", "", 3},
		{"net.transmitted.average", "vmnic0", 9}, {"net.transmitted.average", "vmnic7", 1},
		{"datastore.totalReadLatency.average", "5f-uuid", 4}, {"datastore.totalWriteLatency.average", "5f-uuid", 8}, {"datastore.totalWriteLatency.average", "other", 1},
	}, plan)
	if host.Metrics["disk.kernel_latency"].Value != 2 || host.Metrics["disk.latency"].Value != 3 {
		t.Errorf("host %+v", host.Metrics)
	}
	if nic.Metrics["net.transmitted"].Value != 9 || len(nic.Metrics) != 1 {
		t.Errorf("nic %+v", nic.Metrics)
	}
	if ds.Metrics["latency.read"].Value != 4 || ds.Metrics["latency.write"].Value != 8 {
		t.Errorf("datastore %+v", ds.Metrics)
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
