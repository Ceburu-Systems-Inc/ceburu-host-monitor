package delivery

import (
	"net"
	"slices"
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

// vsphereResourceKeys are the resource attributes the C++ vCenter mapper sends: the vCenter's
// identity and, on an ESXi host a vCenter reports, the link back to it.
var vsphereResourceKeys = []string{"agentless.vcenter.instance_uuid", "agentless.esxi.vcenter", "agentless.esxi.vcenter_instance_uuid",
	"agentless.esxi.datacenter", "agentless.esxi.cluster", "agentless.esxi.cluster_moref", "agentless.esxi.vcenter_host_moref",
	"agentless.esxi.collection_path", "agentless.monitoring.reason"}

// maxRelationshipPoints caps agentless.vcenter.network.host_link across all networks, as C++ does.
const maxRelationshipPoints = 2000

// vcenterIdentity are the resource attributes a vCenter batch names. On a vCenter appliance the
// operating system's batches keep them, so the one resource does not change name between groups.
var vcenterIdentity = []string{"host.name", "os.name", "os.version", "os.type", "agentless.vcenter.instance_uuid"}

// vmonService is one vMon service as the appliance's services group counts it.
type vmonService struct{ name, state, startType string }

// onVCenterAppliance is true for a batch of the vCenter appliance the agent runs on: its own groups
// and its vCenter's all report under the vCenter's resource.
func onVCenterAppliance(b hm.Batch) bool { return b.Target.Resource != "" }

// vcenterName is the vCenter's host name: name when usable, else the target's hostname label, else
// the host of its address.
func vcenterName(b hm.Batch, name string) string {
	switch {
	case hm.UsableHostname(name):
		return name
	case hm.UsableHostname(b.Target.Labels["hostname"]):
		return b.Target.Labels["hostname"]
	}
	return hm.AddressHost(b.Target.Address)
}

// vcenterBatch is true for a vSphere batch from a vCenter. Its resource is the vCenter itself and
// every host it collects becomes a resource of its own.
func vcenterBatch(b hm.Batch, recs []hm.Record) bool {
	if !isVSphere(b) {
		return false
	}
	if b.Target.Class == asset.VirtualizationManager || getFacts(factsKey(b)).vcenter {
		return true
	}
	for _, r := range recs {
		if attrString(r, "kind") == "vcenter" {
			return true
		}
	}
	return false
}

func vcenterOSType(osType string) string {
	switch lower := strings.ToLower(osType); {
	case strings.HasPrefix(lower, "linux"):
		return "linux"
	case strings.HasPrefix(lower, "win"):
		return "windows"
	}
	return "other"
}

// vcenter maps the vCenter's own records to agentless.vcenter.*. Host, VM and datastore series of
// the managed hosts go to their own resources (managedHosts), never to the vCenter's.
func (m *mapper) vcenter() {
	var center, events, tasks, uplinks, appliance *hm.Record
	var clusters, hosts, stores, networks, alarms, failed, services, filesystems, nics, processes, disks, interfaces []hm.Record
	for i, r := range m.recs {
		switch attrString(r, "kind") {
		case "vcenter":
			center = &m.recs[i]
		case "vcenter_events":
			events = &m.recs[i]
		case "vcenter_tasks":
			tasks = &m.recs[i]
		case "vcenter_uplinks":
			uplinks = &m.recs[i]
		case "cluster":
			clusters = append(clusters, r)
		case "hypervisor_host":
			hosts = append(hosts, r)
		case "datastore":
			stores = append(stores, r)
		case "virtual_network":
			networks = append(networks, r)
		case "alarm":
			alarms = append(alarms, r)
		case "failed_task":
			failed = append(failed, r)
		case "appliance":
			appliance = &m.recs[i]
		case "appliance_service":
			services = append(services, r)
		case "appliance_filesystem":
			filesystems = append(filesystems, r)
		case "appliance_nic":
			nics = append(nics, r)
		case "appliance_process":
			processes = append(processes, r)
		case "appliance_disk":
			disks = append(disks, r)
		case "appliance_interface":
			interfaces = append(interfaces, r)
		}
	}
	setFacts(factsKey(m.b), func(f *hostFacts) {
		f.vcenter = true
		if center == nil {
			return
		}
		previous := f.res
		f.res = map[string]string{"host.name": vcenterName(m.b, attrString(*center, "hostname")), "os.name": "VMware vCenter", "os.version": attrString(*center, "version"), "os.type": vcenterOSType(attrString(*center, "os_type")),
			"agentless.vcenter.instance_uuid": attrString(*center, "instance_uuid")}
		if appliance != nil {
			f.mac = attrString(*appliance, "mac")
			f.res["os.kernel.version"] = attrString(*appliance, "kernel_version")
			f.res["agentless.logged_in_users"] = strings.Join(attrStrings(*appliance, "logged_in_users"), ",")
		}
		if onVCenterAppliance(m.b) { // the appliance's own system batches named the rest
			for key, value := range previous {
				if f.res[key] == "" {
					f.res[key] = value
				}
			}
		}
	})
	m.facts = getFacts(factsKey(m.b))
	if center == nil {
		return
	}
	for _, key := range sortedKeys(center.Metrics) {
		metric := center.Metrics[key]
		m.gauge("agentless.vcenter."+key, metric.Unit, metric.Value)
	}
	for _, res := range []string{"cpu", "memory"} {
		capacity, ok := val(*center, res+".capacity")
		used, _ := val(*center, res+".used")
		if ok {
			m.gauge("agentless.vcenter."+res+".available", center.Metrics[res+".capacity"].Unit, max(capacity-used, 0))
			m.gauge("agentless.vcenter."+res+".utilization", "1", ratio(used, capacity))
		}
	}
	if capacity, ok := val(*center, "storage.capacity"); ok {
		free, _ := val(*center, "storage.free")
		m.gauge("agentless.vcenter.storage.used", "By", capacity-free)
		m.gauge("agentless.vcenter.storage.utilization", "1", ratio(capacity-free, capacity))
	}
	// On the appliance the agent's own groups send these series, read locally.
	if appliance != nil && !onVCenterAppliance(m.b) {
		m.appliance(*appliance, services, filesystems, nics)
		m.applianceOS(*appliance, processes, disks, interfaces)
	}
	m.vmGuests(attrString(*center, "instance_uuid"))
	for _, r := range clusters {
		m.vcenterCluster(r)
	}
	for _, r := range hosts {
		labels := []string{"vcenter.host.name", attrString(r, "name"), "vcenter.host.moref", attrString(r, "moref"), "vcenter.host.uuid", attrString(r, "hardware_uuid"),
			"vcenter.host.version", attrString(r, "version"), "vcenter.host.build", attrString(r, "build"), "vcenter.datacenter.name", attrString(r, "datacenter"),
			"vcenter.cluster.name", attrString(r, "cluster"), "vcenter.host.owner", attrString(r, "owner"), "vcenter.host.collection", attrString(r, "collection"),
			"vcenter.cluster.moref", attrString(r, "cluster_moref"), "vcenter.datacenter.moref", attrString(r, "datacenter_moref"),
			"vcenter.host.standalone", strconv.FormatBool(r.Attributes["standalone_compute"] == true)}
		state := attrString(r, "connection_state")
		m.gauge("agentless.vcenter.host.connection_state", "1", statusGauge(state, "connected"), append(labels, "vcenter.host.connection_state_text", state)...)
		if attrString(r, "maintenance_mode") != "" {
			m.gauge("agentless.vcenter.host.maintenance_mode", "1", statusGauge(attrString(r, "maintenance_mode"), "true"), labels...)
		}
		if status := attrString(r, "status"); status != "" {
			m.gauge("agentless.vcenter.host.overall_status", "1", statusGauge(status, "green"), append(labels, "vcenter.host.overall_status_text", status)...)
		}
	}
	for _, r := range stores {
		m.vcenterDatastore(r)
	}
	m.vcenterNetworks(networks, hosts)
	for _, r := range alarms {
		labels := []string{"vcenter.alarm.name", attrString(r, "name"), "vcenter.alarm.key", attrString(r, "key"), "vcenter.alarm.moref", attrString(r, "alarm_moref"),
			"vcenter.alarm.severity", attrString(r, "severity"), "vcenter.alarm.entity.name", attrString(r, "entity_name"), "vcenter.alarm.entity.type", attrString(r, "entity_type"),
			"vcenter.alarm.entity.moref", attrString(r, "entity_moref"), "vcenter.alarm.triggered_at", attrString(r, "triggered_at"), "vcenter.alarm.acknowledged", attrString(r, "acknowledged")}
		m.gauge("agentless.vcenter.alarm.active", "1", 1, labels...)
	}
	if uplinks != nil {
		labels := []string{"vcenter.scope", "physical_nics", "vcenter.coverage.reason", attrString(*uplinks, "reason")}
		for _, key := range []string{"hosts_connected", "hosts_reporting", "nic_count", "nic_up_count", "received", "transmitted", "errors_rx", "errors_tx", "dropped_rx", "dropped_tx"} {
			if metric, ok := uplinks.Metrics[key]; ok {
				m.gauge("agentless.vcenter.network."+key, metric.Unit, metric.Value, labels...)
			}
		}
		rx, hasRx := val(*uplinks, "received")
		tx, hasTx := val(*uplinks, "transmitted")
		if hasRx && hasTx {
			m.gauge("agentless.vcenter.network.throughput", "KiBy/s", rx+tx, labels...)
		}
	}
	for _, w := range []struct {
		row    *hm.Record
		prefix string
	}{{events, "agentless.vcenter.events."}, {tasks, "agentless.vcenter.tasks."}} {
		if w.row == nil {
			continue
		}
		labels := []string{"vcenter.window.start", attrString(*w.row, "window_start"), "vcenter.window.truncated", attrString(*w.row, "truncated"), "vcenter.window.first", attrString(*w.row, "first")}
		for _, key := range sortedKeys(w.row.Metrics) {
			m.gauge(w.prefix+key, w.row.Metrics[key].Unit, w.row.Metrics[key].Value, labels...)
		}
	}
	for _, r := range failed {
		m.gauge("agentless.vcenter.tasks.failed", "1", 1, "vcenter.task.key", attrString(r, "key"), "vcenter.task.description_id", attrString(r, "description_id"),
			"vcenter.task.entity_name", attrString(r, "entity_name"), "vcenter.task.complete_time", attrString(r, "complete_time"), "vcenter.task.fault", attrString(r, "fault"))
	}
}

func (m *mapper) vcenterCluster(r hm.Record) {
	labels := []string{"vcenter.cluster.name", attrString(r, "name"), "vcenter.cluster.moref", attrString(r, "moref"),
		"vcenter.datacenter.name", attrString(r, "datacenter"), "vcenter.datacenter.moref", attrString(r, "datacenter_moref")}
	if status := attrString(r, "status"); status != "" {
		m.gauge("agentless.vcenter.cluster.overall_status", "1", statusGauge(status, "green"), append(labels, "vcenter.cluster.overall_status_text", status)...)
	}
	for _, key := range sortedKeys(r.Metrics) {
		m.gauge("agentless.vcenter.cluster."+key, r.Metrics[key].Unit, r.Metrics[key].Value, labels...)
	}
}

func (m *mapper) vcenterDatastore(r hm.Record) {
	labels := []string{"vcenter.datastore.name", attrString(r, "name"), "vcenter.datastore.moref", attrString(r, "moref"),
		"vcenter.datastore.type", attrString(r, "storage_type"), "vcenter.datacenter.name", attrString(r, "datacenter")}
	accessible := attrString(r, "accessible") == "true"
	if attrString(r, "accessible") != "" {
		m.gauge("agentless.vcenter.datastore.accessible", "1", statusGauge(attrString(r, "accessible"), "true"), labels...)
	}
	capacity, hasCap := val(r, "storage.capacity")
	free, hasFree := val(r, "storage.free")
	if accessible && hasCap && hasFree {
		m.gauge("agentless.vcenter.datastore.capacity", "By", capacity, labels...)
		m.gauge("agentless.vcenter.datastore.free", "By", free, labels...)
		m.gauge("agentless.vcenter.datastore.used", "By", capacity-free, labels...)
		m.gauge("agentless.vcenter.datastore.utilization", "1", ratio(capacity-free, capacity), labels...)
	}
	reporting, ok := val(r, "hosts_reporting")
	if !ok {
		return
	}
	attrs := textAttributes(append(labels, "vcenter.datastore.uuid", attrString(r, "uuid"), "vcenter.latency_method", attrString(r, "latency_method"))...)
	if mounted, ok := val(r, "mounted_hosts"); ok {
		attrs = append(attrs, textAttribute("vcenter.datastore.shared", strconv.FormatBool(mounted > 1)), numberAttribute("vcenter.datastore.mounted_hosts", mounted))
	}
	attrs = append(attrs, numberAttribute("vcenter.datastore.hosts_reporting", reporting))
	for _, p := range []struct{ name, metric, unit string }{
		{"read", "read", "KiBy/s"}, {"write", "write", "KiBy/s"}, {"read_iops", "read_iops", "1/s"}, {"write_iops", "write_iops", "1/s"},
		{"latency.read", "read_latency", "ms"}, {"latency.write", "write_latency", "ms"},
	} {
		if v, ok := val(r, p.name); ok {
			m.point("agentless.vcenter.datastore."+p.metric, p.unit, v, attrs)
		}
	}
	readIOPS, hasRead := val(r, "read_iops")
	writeIOPS, hasWrite := val(r, "write_iops")
	if hasRead && hasWrite {
		m.point("agentless.vcenter.datastore.iops", "1/s", readIOPS+writeIOPS, attrs)
	}
}

func (m *mapper) vcenterNetworks(networks, hosts []hm.Record) {
	names := map[string]string{}
	for _, h := range hosts {
		names[attrString(h, "moref")] = attrString(h, "name")
	}
	links := 0
	for _, r := range networks {
		labels := []string{"vcenter.network.name", attrString(r, "name"), "vcenter.network.moref", attrString(r, "moref"), "vcenter.network.type", attrString(r, "network_type")}
		if attrString(r, "accessible") != "" {
			m.gauge("agentless.vcenter.network.accessible", "1", statusGauge(attrString(r, "accessible"), "true"), labels...)
		}
		hostCount, _ := val(r, "host_count")
		vmCount, _ := val(r, "vm_count")
		m.gauge("agentless.vcenter.network.host_count", "1", hostCount, labels...)
		m.gauge("agentless.vcenter.network.vm_count", "1", vmCount, labels...)
		for _, moref := range attrStrings(r, "hosts") {
			if links >= maxRelationshipPoints {
				break
			}
			links++
			m.gauge("agentless.vcenter.network.host_link", "1", 1, append(labels, "vcenter.host.moref", moref, "vcenter.host.name", names[moref])...)
		}
	}
}

// managedResource is one host a vCenter collects: its resource and its points.
type managedResource struct {
	attrs  []*common.KeyValue
	points []*metrics.Metric
}

// managedHosts gives each host the vCenter collects a resource of its own, mapped by the ESXi
// mapper over that host's records: its VMs and their snapshots, its NICs and adapters and the
// datastores it mounts. Hosts a peer target collects directly get none; excluded and not connected
// hosts get only their outcome.
func managedHosts(b hm.Batch, recs []hm.Record, at uint64) []managedResource {
	var center *hm.Record
	var hosts []hm.Record
	for i, r := range recs {
		switch attrString(r, "kind") {
		case "vcenter":
			center = &recs[i]
		case "hypervisor_host":
			if attrString(r, "owner") == "vcenter" {
				hosts = append(hosts, r)
			}
		}
	}
	if center == nil || b.Health.Status == "failed" || b.Health.Status == "ignored" {
		return nil
	}
	sort.Slice(hosts, func(i, j int) bool { return hosts[i].ID < hosts[j].ID })
	var out []managedResource
	for _, h := range hosts {
		moref := attrString(h, "moref")
		name := attrString(h, "name")
		address := name
		if ips := attrStrings(h, "ip_addresses"); net.ParseIP(name) == nil && len(ips) > 0 {
			address = ips[0]
		}
		sub := b
		sub.Target = hm.TargetIdentity{ID: b.Target.ID + "/" + moref, Class: asset.Hypervisor, Address: address, OS: b.Target.OS, Transport: b.Target.Transport}
		sub.Records, sub.Changes = nil, nil
		link := hostLink(b, *center, h)
		m := &mapper{b: sub, at: at, recs: hostRecords(recs, h)}
		switch collection := attrString(h, "collection"); collection {
		case "excluded":
			sub.Health.Status = "ignored"
			m.b = sub
			m.gauge("agentless.monitoring.outcome", "1", 1)
		case "skipped_not_connected":
			link["agentless.monitoring.reason"] = "vcenter_host_" + attrString(h, "connection_state")
			m.gauge("agentless.monitoring.outcome", "1", 1)
		default:
			m.gauge("agentless.collection.success", "1", 1)
			m.facts = getFacts(sub.Target.ID)
			m.hypervisor()
		}
		setFacts(sub.Target.ID, func(f *hostFacts) {
			if f.res == nil {
				f.res = map[string]string{}
			}
			delete(f.res, "agentless.monitoring.reason") // the link names this cycle's, if any
			f.res["host.name"] = name
			for key, value := range link {
				f.res[key] = value
			}
		})
		attrs := legacyResource(sub)
		kept := attrs[:0]
		for _, a := range attrs {
			switch {
			case a.Key == "host.id":
			case a.Key == "agentless.monitoring.status" && attrString(h, "collection") == "skipped_not_connected":
				kept = append(kept, textAttribute(a.Key, "non-monitoring"))
			default:
				kept = append(kept, a)
			}
		}
		out = append(out, managedResource{attrs: kept, points: m.out})
	}
	return out
}

// hostRecords is the part of a vCenter batch that belongs to one host.
func hostRecords(recs []hm.Record, host hm.Record) []hm.Record {
	moref := attrString(host, "moref")
	vms := map[string]bool{}
	out := []hm.Record{host}
	for _, r := range recs {
		switch attrString(r, "kind") {
		case "virtual_machine":
			if attrString(r, "host") == moref {
				vms[r.ID] = true
				out = append(out, r)
			}
		case "datastore":
			for _, h := range attrStrings(r, "hosts") {
				if h == moref {
					out = append(out, r)
					break
				}
			}
		default:
			if strings.HasPrefix(r.ID, host.ID+":") {
				out = append(out, r)
			}
		}
	}
	for _, r := range recs {
		if vm, _, ok := strings.Cut(r.ID, ":snapshot:"); ok && attrString(r, "kind") == "vm_snapshot" && vms[vm] {
			out = append(out, r)
		}
	}
	return out
}

// appliance maps the vCenter appliance API figures to the common system, service, interface and
// disk keywords, as the C++ common mapper and VCenterMetricsMapper send them for a vCenter.
func (m *mapper) appliance(r hm.Record, services, filesystems, nics []hm.Record) {
	if v, ok := val(r, "cpu_percent"); ok {
		m.gauge("system.cpu.utilization", "1", v/100)
	}
	m.usage(r, "system.memory.usage", "memory_used", "memory_total")
	if v, ok := val(r, "swap_used"); ok && v > 0 {
		m.gauge("system.paging.usage", "By", v, "state", "used")
	}
	if v, ok := val(r, "swap_total"); ok && v > 0 {
		m.gauge("system.paging.usage", "By", v, "state", "total")
	}
	disks := *m
	disks.recs = filesystems
	disks.storage()
	m.out = disks.out
	device := []string{"device", "virtual_disks"}
	for _, d := range []struct{ key, direction string }{{"disk.read", "read"}, {"disk.write", "write"}} {
		if v, ok := val(r, d.key); ok {
			m.gauge("system.disk.io", "By/s", v*1024, append(device, "direction", d.direction)...)
		}
	}
	read, readKnown := val(r, "disk.read_iops")
	write, writeKnown := val(r, "disk.write_iops")
	if readKnown && writeKnown {
		m.gauge("agentless.disk.iops", "1/s", read+write, device...)
	}
	var received, sent float64
	for _, n := range nics {
		name := attrString(n, "name")
		in, inKnown := val(n, "rx_bytes")
		out, outKnown := val(n, "tx_bytes")
		if inKnown {
			m.gauge("agentless.network.interface.received_kibs", "Kib/s", in*8, "agentless.network.interface.name", name)
		}
		if outKnown {
			m.gauge("agentless.network.interface.sent_kibs", "Kib/s", out*8, "agentless.network.interface.name", name)
		}
		if !strings.EqualFold(name, "lo") {
			received, sent = received+max(in, 0), sent+max(out, 0)
		}
	}
	if received+sent <= 0 { // no API rates: the SSH reading, when there is one
		received, _ = val(r, "throughput_received_kbps")
		sent, _ = val(r, "throughput_sent_kbps")
	}
	m.throughput(received, sent)
	m.applianceServices(services, true)
}

// applianceServices maps the appliance's vMon services; counts adds their totals. When the agent runs
// on the appliance the services group sends the totals instead, its units and the vMon services each
// counted once (see rememberVMon).
func (m *mapper) applianceServices(services []hm.Record, counts bool) {
	var running, stopped, failed float64
	for _, svc := range services {
		id, state, startType := attrString(svc, "name"), attrString(svc, "state"), attrString(svc, "startup_type")
		up, down, broken := vmonTally(state, startType)
		running, stopped, failed = running+up, stopped+down, failed+broken
		class := ""
		if name := slug(id); name != "" {
			class = "service." + name
		}
		pid := attrString(svc, "pid")
		if pid == "0" {
			pid = ""
		}
		labels := []string{"service.name", id, "service.state", state, "service.display_name", attrString(svc, "display_name"), "service.class_id", class,
			"service.start_type", startType, "service.account", attrString(svc, "account"), "service.pid", pid, "vcenter.service.health", attrString(svc, "health")}
		m.gauge("agentless.service.up", "1", statusGauge(state, "STARTED"), labels...)
		if window, ok := val(svc, "restart_window_hours"); ok && window > 0 {
			frequency, _ := val(svc, "failure_frequency")
			m.gauge("agentless.service.failure_frequency", "1/d", frequency, labels...)
		}
		for _, c := range []struct{ metric, key, unit string }{{"agentless.service.cpu.utilization", "cpu_percent", "%"}, {"agentless.service.memory.usage", "memory_bytes", "By"},
			{"agentless.service.memory.utilization", "memory_percent", "%"}, {"agentless.service.disk.read_bytes_per_sec", "read_bytes_per_sec", "By/s"},
			{"agentless.service.disk.write_bytes_per_sec", "write_bytes_per_sec", "By/s"}} {
			if v, ok := val(svc, c.key); ok {
				m.gauge(c.metric, c.unit, v, labels...)
			}
		}
	}
	if counts && len(services) > 0 {
		m.gauge("agentless.service.count", "1", float64(len(services)))
		m.gauge("agentless.service.running_count", "1", running)
		m.gauge("agentless.service.stopped_count", "1", stopped)
		m.gauge("agentless.service.failed_count", "1", failed)
	}
}

// vmonTally is how a vMon service counts in the service totals: running when STARTED, stopped when
// STOPPED, and failed when it starts automatically but is not running.
func vmonTally(state, startType string) (running, stopped, failed float64) {
	if strings.EqualFold(state, "STARTED") {
		running = 1
	} else if strings.EqualFold(startType, "AUTOMATIC") {
		failed = 1
	}
	if strings.EqualFold(state, "STOPPED") {
		stopped = 1
	}
	return running, stopped, failed
}

// rememberVMon keeps a complete vMon reading of the appliance the agent runs on, for the services
// group's totals; a partial one leaves the last complete reading in place.
func (m *mapper) rememberVMon() {
	if m.b.Health.Partial {
		return
	}
	services := []vmonService{}
	for _, r := range m.recs {
		if attrString(r, "kind") == "appliance_service" && attrString(r, "name") != "" {
			services = append(services, vmonService{attrString(r, "name"), attrString(r, "state"), attrString(r, "startup_type")})
		}
	}
	setFacts(factsKey(m.b), func(f *hostFacts) { f.vmon = services })
}

// applianceOS maps the appliance's host figures and what its SSH reading added (see the hypervisor
// package): the common CPU detail, load, process, disk and interface keywords a Linux host sends.
// Disk I/O and interface rates the API already gave are not sent again; only their remaining series are.
func (m *mapper) applianceOS(r hm.Record, processes, disks, interfaces []hm.Record) {
	for _, g := range hostGauges {
		if v, ok := val(r, g.name); ok && v > 0 {
			m.gauge(g.metric, g.unit, v*g.scale)
		}
	}
	for _, c := range attrMaps(r, "usage_per_core") {
		if usage, ok := c["usage"].(float64); ok {
			m.gauge("agentless.cpu.usage_per_core", "1", usage/100, "cpu", mapText(c, "cpu"))
		}
	}
	for _, d := range disks {
		device := attrString(d, "name")
		if attrString(d, "utilization_only") != "true" {
			read, _ := val(d, "read_bytes_per_sec")
			write, _ := val(d, "write_bytes_per_sec")
			m.gauge("system.disk.io", "By/s", read, "device", device, "direction", "read")
			m.gauge("system.disk.io", "By/s", write, "device", device, "direction", "write")
		}
		if v, ok := val(d, "io_utilization"); ok {
			m.gauge("system.disk.io_utilization", "1", v/100, "device", device)
		}
		if v, ok := val(d, "iops"); ok {
			m.gauge("agentless.disk.iops", "1/s", v, "device", device)
		}
	}
	for _, n := range interfaces {
		name := attrString(n, "name")
		iface := []string{"agentless.network.interface.name", name, "agentless.network.interface.mac", attrString(n, "mac"), "agentless.network.interface.ipv4", attrString(n, "ipv4")}
		for _, d := range []struct{ direction, octets, errors string }{{"receive", "in_octets", "in_errors"}, {"transmit", "out_octets", "out_errors"}} {
			if v, ok := val(n, d.octets); ok {
				m.gauge("system.network.io", "By", v, append([]string{"device", name, "direction", d.direction}, iface...)...)
			}
			if v, ok := val(n, d.errors); ok && v > 0 {
				m.gauge("system.network.errors", "1", v, "device", name, "direction", d.direction)
			}
		}
		if v, ok := val(n, "in_kbps"); ok {
			m.gauge("agentless.network.interface.received_kibs", "Kib/s", v, iface...)
		}
		if v, ok := val(n, "out_kbps"); ok {
			m.gauge("agentless.network.interface.sent_kibs", "Kib/s", v, iface...)
		}
		inErr, _ := val(n, "in_errors_per_min")
		outErr, _ := val(n, "out_errors_per_min")
		m.gauge("agentless.network.interface.received_errors_per_min", "1", inErr, iface...)
		m.gauge("agentless.network.interface.sent_errors_per_min", "1", outErr, iface...)
	}
	for _, d := range []struct{ key, direction string }{{"errors_per_min_receive", "receive"}, {"errors_per_min_transmit", "transmit"}} {
		if v, ok := val(r, d.key); ok && v > 0 {
			m.gauge("agentless.network.errors_per_min.summary", "1", v, "direction", d.direction)
		}
	}
	if len(processes) == 0 {
		return
	}
	classes := map[string]int{}
	var threads float64
	for _, p := range processes {
		classes["process."+slug(attrString(p, "name"))]++
		t, _ := val(p, "threads")
		threads += t
	}
	top := func(key string) []hm.Record {
		ranked := slices.Clone(processes)
		sort.SliceStable(ranked, func(i, j int) bool {
			a, _ := val(ranked[i], key)
			b, _ := val(ranked[j], key)
			return a > b
		})
		return ranked[:min(len(ranked), topProcesses)]
	}
	for _, p := range top("memory_bytes") {
		labels := processLabels(p, false, nil)
		if v, ok := val(p, "cpu_percent"); ok && v > 0 {
			m.gauge("process.cpu.utilization", "1", v/100, labels...)
		}
		if v, ok := val(p, "memory_bytes"); ok && v > 0 {
			m.gauge("process.memory.usage", "By", v, labels...)
		}
		if v, ok := val(p, "memory_percent"); ok && v > 0 {
			m.gauge("process.memory.utilization", "1", v/100, labels...)
		}
		if v, ok := val(p, "threads"); ok && v > 0 {
			m.gauge("process.threads", "1", v, labels...)
		}
	}
	for _, p := range processes {
		m.gauge("agentless.process.info", "1", 1, processLabels(p, true, classes)...)
	}
	for _, d := range []struct{ metric, key string }{{"agentless.process.disk.read_bytes_per_sec", "read_bytes_per_sec"}, {"agentless.process.disk.write_bytes_per_sec", "write_bytes_per_sec"}} {
		for _, p := range top(d.key) {
			if v, ok := val(p, d.key); ok && v > 0 {
				m.gauge(d.metric, "By/s", v, processLabels(p, false, nil)...)
			}
		}
	}
	m.gauge("agentless.process.thread_count", "1", threads)
}

// vmGuests holds, by guest address, the correlation keys of the VMs a vCenter marked as monitorable
// guests (guest_target). A Windows or Linux resource on that address carries them, as the C++ vm.*
// asset metadata, for up to an hour after the vCenter last reported the VM.
var vmGuests = struct {
	sync.Mutex
	byIP map[string]vmGuest
}{byIP: map[string]vmGuest{}}

type vmGuest struct {
	vcenter string
	attrs   []string
	seen    time.Time
}

func (m *mapper) vmGuests(vcenterUUID string) {
	vcenter := hm.AddressHost(m.b.Target.Address)
	now := time.Now()
	vmGuests.Lock()
	defer vmGuests.Unlock()
	for ip, g := range vmGuests.byIP {
		if g.vcenter == m.b.Target.ID {
			delete(vmGuests.byIP, ip)
		}
	}
	for _, r := range m.recs {
		if attrString(r, "kind") != "virtual_machine" || r.Attributes["guest_target"] != true {
			continue
		}
		attrs := []string{"agentless.esxi.vm.instance_uuid", attrString(r, "instance_uuid"), "agentless.esxi.vm.name", attrString(r, "name"),
			"agentless.esxi.vm.vcenter", vcenter, "agentless.esxi.vm.vcenter_instance_uuid", vcenterUUID, "agentless.esxi.vm.host_moref", attrString(r, "host")}
		for _, ip := range attrStrings(r, "guest_ips") {
			if vmGuests.byIP[ip].vcenter == "" { // the first VM that claims an address keeps it
				vmGuests.byIP[ip] = vmGuest{m.b.Target.ID, attrs, now}
			}
		}
	}
}

func vmGuestAttributes(ip string) []string {
	vmGuests.Lock()
	defer vmGuests.Unlock()
	g, ok := vmGuests.byIP[ip]
	if !ok || time.Since(g.seen) > time.Hour {
		return nil
	}
	return g.attrs
}

// hostLink is the resource link from a managed ESXi host back to its vCenter.
func hostLink(b hm.Batch, center, h hm.Record) map[string]string {
	return map[string]string{"agentless.esxi.vcenter": hm.AddressHost(b.Target.Address), "agentless.esxi.vcenter_instance_uuid": attrString(center, "instance_uuid"),
		"agentless.esxi.datacenter": attrString(h, "datacenter"), "agentless.esxi.cluster": attrString(h, "cluster"), "agentless.esxi.cluster_moref": attrString(h, "cluster_moref"),
		"agentless.esxi.vcenter_host_moref": attrString(h, "moref"), "agentless.esxi.collection_path": "vcenter"}
}
