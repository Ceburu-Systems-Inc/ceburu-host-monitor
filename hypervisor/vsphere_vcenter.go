package hypervisor

import (
	"context"
	"encoding/json"
	"maps"
	"net"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/vmware/govmomi/property"
	"github.com/vmware/govmomi/view"
	"github.com/vmware/govmomi/vim25"
	"github.com/vmware/govmomi/vim25/methods"
	"github.com/vmware/govmomi/vim25/mo"
	"github.com/vmware/govmomi/vim25/types"

	hostmonitor "github.com/Ceburu-Systems-Inc/ceburu-host-monitor"
	"github.com/Ceburu-Systems-Inc/ceburu-host-monitor/transport"
)

// vcenterTypes are the container objects only a vCenter lists; they place hosts, datastores and
// networks in their datacenter and cluster. ComputeResource covers clusters.
var vcenterTypes = []string{"Folder", "Datacenter", "ComputeResource", "DistributedVirtualSwitch"}

var vcenterProps = []types.PropertySpec{
	{Type: "Folder", PathSet: []string{"name", "parent"}},
	{Type: "Datacenter", PathSet: []string{"name", "parent"}},
	{Type: "ComputeResource", PathSet: []string{"name", "parent"}},
	{Type: "ClusterComputeResource", PathSet: []string{"name", "parent", "overallStatus", "summary", "configurationEx"}},
	{Type: "DistributedVirtualSwitch", PathSet: []string{"name"}},
}

const (
	vcenterEventPage   = 1000
	vcenterTaskPage    = 100
	vcenterMaxPages    = 5
	vcenterFailedTasks = 20
	vcenterFirstWindow = 60 * time.Second
)

func isVCenter(about types.AboutInfo) bool {
	return strings.EqualFold(about.ApiType, "VirtualCenter") || strings.HasPrefix(strings.ToLower(about.ProductLineId), "vpx")
}

type vcObject struct{ typ, name, parent string }

// vcenterInventory gathers what a vCenter's inventory pages say about placement and membership,
// then derives the vCenter-level records once every page is read.
type vcenterInventory struct {
	target   hostmonitor.Target
	about    types.AboutInfo
	objects  map[string]vcObject
	clusters []types.ObjectContent
	hosts    []*hostmonitor.Record
	vms      []*hostmonitor.Record
	stores   []*hostmonitor.Record
	networks []*hostmonitor.Record
	nics     []*hostmonitor.Record
	switches int
	complete bool
}

func newVCenterInventory(target hostmonitor.Target, about types.AboutInfo) *vcenterInventory {
	return &vcenterInventory{target: target, about: about, objects: map[string]vcObject{}}
}

// sameName compares host names case-insensitively; a short name matches the first label of a
// qualified one, but two qualified names never match across domains.
func sameName(a, b string) bool {
	a, b = strings.ToLower(strings.TrimSuffix(a, ".")), strings.ToLower(strings.TrimSuffix(b, "."))
	if a == "" || b == "" {
		return false
	}
	if a == b {
		return true
	}
	if net.ParseIP(a) != nil || net.ParseIP(b) != nil || strings.Contains(a, ".") && strings.Contains(b, ".") {
		return false
	}
	return firstLabel(a) == firstLabel(b)
}

// firstLabel is the lowercase first DNS label of a host name.
func firstLabel(name string) string {
	label, _, _ := strings.Cut(strings.ToLower(name), ".")
	return label
}

// collection says how this vCenter collects a managed host: not when it is excluded or not
// connected, otherwise fully.
func (v *vcenterInventory) collection(h *hostmonitor.Record) string {
	names := append([]string{attrText(*h, "name"), attrText(*h, "hostname")}, attrStrings(*h, "ip_addresses")...)
	switch {
	case hostmonitor.MatchesDevice(v.target.ExcludeDevices, names...):
		return "excluded"
	case attrText(*h, "connection_state") != string(types.HostSystemConnectionStateConnected):
		return "skipped_not_connected"
	}
	return "success"
}

func attrStrings(r hostmonitor.Record, key string) []string {
	s, _ := r.Attributes[key].([]string)
	return s
}

func refValue(v any) string {
	if ref, ok := v.(types.ManagedObjectReference); ok {
		return ref.Value
	}
	return ""
}

// observe takes the container objects of a page and reports true for them; the rest become records.
func (v *vcenterInventory) observe(content types.ObjectContent) bool {
	props := propertyMap(content)
	name, _ := props["name"].(string)
	v.objects[content.Obj.Value] = vcObject{typ: content.Obj.Type, name: name, parent: refValue(props["parent"])}
	switch content.Obj.Type {
	case "ClusterComputeResource":
		v.clusters = append(v.clusters, content)
		return true
	case "DistributedVirtualSwitch", "VmwareDistributedVirtualSwitch":
		v.switches++
		return true
	case "Folder", "Datacenter", "ComputeResource":
		return true
	}
	return false
}

// track keeps the membership of a host, VM, datastore or network row for the derived records.
func (v *vcenterInventory) track(content types.ObjectContent, row *hostmonitor.Record) {
	props := propertyMap(content)
	row.Attributes["moref"] = content.Obj.Value
	if o := v.objects[content.Obj.Value]; o.name == "" {
		o.name = attrText(*row, "name")
		v.objects[content.Obj.Value] = o
	}
	switch row.Attributes["kind"] {
	case "hypervisor_host":
		v.hosts = append(v.hosts, row)
		if ips := vnicAddresses(props); len(ips) > 0 {
			row.Attributes["ip_addresses"] = ips
		}
	case "virtual_machine":
		v.vms = append(v.vms, row)
	case "datastore":
		v.stores = append(v.stores, row)
		if mounts, ok := props["host"].(types.ArrayOfDatastoreHostMount); ok {
			hosts := make([]string, 0, len(mounts.DatastoreHostMount))
			for _, m := range mounts.DatastoreHostMount {
				hosts = append(hosts, m.Key.Value)
			}
			row.Attributes["hosts"] = hosts
			row.Metrics["mounted_hosts"] = gauge(float64(len(hosts)), "1")
		}
	case "virtual_network":
		v.networks = append(v.networks, row)
		row.Attributes["network_type"] = content.Obj.Type
		if summary, ok := props["summary.accessible"].(bool); ok {
			row.Attributes["accessible"] = summary
		}
		hosts, _ := props["host"].(types.ArrayOfManagedObjectReference)
		vms, _ := props["vm"].(types.ArrayOfManagedObjectReference)
		refs := make([]string, 0, len(hosts.ManagedObjectReference))
		for _, h := range hosts.ManagedObjectReference {
			refs = append(refs, h.Value)
		}
		row.Attributes["hosts"] = refs
		row.Metrics["host_count"] = gauge(float64(len(refs)), "1")
		row.Metrics["vm_count"] = gauge(float64(len(vms.ManagedObjectReference)), "1")
	}
}

// vnicAddresses are a host's VMkernel IPv4 addresses.
func vnicAddresses(props map[string]any) []string {
	var ips []string
	if vnics, ok := props["config.network.vnic"].(types.ArrayOfHostVirtualNic); ok {
		for _, n := range vnics.HostVirtualNic {
			if ip := n.Spec.Ip; ip != nil && net.ParseIP(ip.IpAddress).To4() != nil {
				ips = append(ips, ip.IpAddress)
			}
		}
	}
	return ips
}

// ancestor walks the parent chain to the nearest object of the type, as far as the pages listed it.
func (v *vcenterInventory) ancestor(ref, typ string) string {
	for range 64 {
		o, ok := v.objects[ref]
		if !ok {
			return ""
		}
		if o.typ == typ {
			return ref
		}
		ref = o.parent
	}
	return ""
}

func (v *vcenterInventory) placeIn(row *hostmonitor.Record, parent string) {
	if dc := v.ancestor(parent, "Datacenter"); dc != "" {
		row.Attributes["datacenter_moref"] = dc
		setAttr(*row, "datacenter", v.objects[dc].name)
	}
}

// records completes the host, datastore and network rows with their placement and returns the
// vCenter, cluster and uplink records. Counts and capacity are left out when a page was missed.
func (v *vcenterInventory) records() []hostmonitor.Record {
	center := newRecord("vsphere:vcenter", "vcenter")
	for key, value := range map[string]string{"name": v.about.Name, "full_name": v.about.FullName, "version": v.about.Version, "build": v.about.Build,
		"vendor": v.about.Vendor, "os_type": v.about.OsType, "api_type": v.about.ApiType, "api_version": v.about.ApiVersion,
		"product_line": v.about.ProductLineId, "instance_uuid": v.about.InstanceUuid} {
		setAttr(center, key, value)
	}
	clusterHosts := map[string][]*hostmonitor.Record{}
	hostCluster := map[string]string{}
	for _, h := range v.hosts {
		parent := v.objects[attrText(*h, "moref")].parent
		p := v.objects[parent]
		if p.typ == "ClusterComputeResource" {
			h.Attributes["cluster_moref"] = parent
			setAttr(*h, "cluster", p.name)
			clusterHosts[parent] = append(clusterHosts[parent], h)
			hostCluster[attrText(*h, "moref")] = parent
		}
		h.Attributes["standalone_compute"] = p.typ == "ComputeResource"
		v.placeIn(h, parent)
		h.Attributes["owner"] = "vcenter"
		setAttr(*h, "collection", v.collection(h))
	}
	for _, d := range v.stores {
		v.placeIn(d, v.objects[attrText(*d, "moref")].parent)
	}
	out := []hostmonitor.Record{center}
	clusterVMs := map[string]float64{}
	for _, vm := range v.vms {
		if vm.Attributes["template"] != true {
			if cluster := hostCluster[attrText(*vm, "host")]; cluster != "" {
				clusterVMs[cluster]++
			}
		}
	}
	for _, content := range v.clusters {
		out = append(out, v.clusterRecord(content, clusterHosts[content.Obj.Value], clusterVMs[content.Obj.Value]))
	}
	if v.complete {
		v.counts(center)
	}
	if uplinks, ok := v.uplinks(); ok {
		out = append(out, uplinks)
	}
	return out
}

func (v *vcenterInventory) clusterRecord(content types.ObjectContent, hosts []*hostmonitor.Record, vms float64) hostmonitor.Record {
	props := propertyMap(content)
	row := newRecord("vsphere:"+content.Obj.Type+":"+content.Obj.Value, "cluster")
	row.Attributes["moref"] = content.Obj.Value
	setAttr(row, "name", v.objects[content.Obj.Value].name)
	v.placeIn(&row, v.objects[content.Obj.Value].parent)
	if status, ok := props["overallStatus"].(types.ManagedEntityStatus); ok {
		setAttr(row, "status", string(status))
	}
	if _, listed := props["name"]; listed {
		var connected, disconnected, notResponding, maintenance float64
		for _, h := range hosts {
			switch attrText(*h, "connection_state") {
			case string(types.HostSystemConnectionStateConnected):
				connected++
			case string(types.HostSystemConnectionStateDisconnected):
				disconnected++
			case string(types.HostSystemConnectionStateNotResponding):
				notResponding++
			}
			if h.Attributes["maintenance_mode"] == true {
				maintenance++
			}
		}
		row.Metrics["host.connected_count"] = gauge(connected, "1")
		row.Metrics["host.disconnected_count"] = gauge(disconnected, "1")
		row.Metrics["host.not_responding_count"] = gauge(notResponding, "1")
		row.Metrics["host.maintenance_count"] = gauge(maintenance, "1")
		row.Metrics["vm.count"] = gauge(vms, "1")
	}
	if summary, ok := propValue[types.ClusterComputeResourceSummary](props["summary"]); ok && summary.UsageSummary != nil {
		usage := summary.UsageSummary
		for _, m := range []struct {
			key   string
			value int32
			unit  string
			scale float64
		}{{"cpu.demand", usage.CpuDemandMhz, "MHz", 1}, {"cpu.entitled", usage.CpuEntitledMhz, "MHz", 1},
			{"memory.demand", usage.MemDemandMB, "By", mib}, {"memory.entitled", usage.MemEntitledMB, "By", mib}} {
			if m.value >= 0 {
				row.Metrics[m.key] = gauge(float64(m.value)*m.scale, m.unit)
			}
		}
	}
	if config, ok := propValue[types.ClusterConfigInfoEx](props["configurationEx"]); ok {
		if config.DasConfig.Enabled != nil {
			row.Metrics["ha.enabled"] = boolGauge(*config.DasConfig.Enabled)
		}
		if config.DrsConfig.Enabled != nil {
			row.Metrics["drs.enabled"] = boolGauge(*config.DrsConfig.Enabled)
		}
	}
	return row
}

const mib = 1 << 20

// counts fills the inventory counts and the capacity rollups the vCenter record carries.
func (v *vcenterInventory) counts(center hostmonitor.Record) {
	count := map[string]float64{"datacenter.count": 0, "cluster.count": float64(len(v.clusters)), "host.count": float64(len(v.hosts)),
		"host.connected_count": 0, "host.disconnected_count": 0, "host.not_responding_count": 0, "host.maintenance_count": 0,
		"vm.count": 0, "vm.powered_on_count": 0, "vm.powered_off_count": 0, "vm.suspended_count": 0, "vm.template_count": 0,
		"datastore.count": float64(len(v.stores)), "datastore.accessible_count": 0, "datastore.inaccessible_count": 0,
		"network.standard_count": 0, "network.distributed_portgroup_count": 0, "network.opaque_count": 0, "network.distributed_switch_count": float64(v.switches)}
	for _, o := range v.objects {
		if o.typ == "Datacenter" {
			count["datacenter.count"]++
		}
	}
	var withHardware, measured, cpuTotal, cpuMeasured, cpuUsed, memTotal, memMeasured, memUsed float64
	for _, h := range v.hosts {
		state := attrText(*h, "connection_state")
		switch state {
		case string(types.HostSystemConnectionStateConnected):
			count["host.connected_count"]++
		case string(types.HostSystemConnectionStateDisconnected):
			count["host.disconnected_count"]++
		case string(types.HostSystemConnectionStateNotResponding):
			count["host.not_responding_count"]++
		}
		if h.Attributes["maintenance_mode"] == true {
			count["host.maintenance_count"]++
		}
		hz, _ := h.Metrics["cpu.frequency"]
		cores, _ := h.Metrics["cpu.core_count"]
		mem, _ := h.Metrics["memory.total"]
		if hz.Value <= 0 || cores.Value <= 0 || mem.Value <= 0 {
			continue
		}
		capacity := hz.Value / 1e6 * cores.Value
		withHardware++
		cpuTotal += capacity
		memTotal += mem.Value
		used, hasCPU := h.Metrics["cpu.used"]
		usedMem, hasMem := h.Metrics["memory.used"]
		if state == string(types.HostSystemConnectionStateConnected) && hasCPU && hasMem {
			measured++
			cpuMeasured += capacity
			cpuUsed += used.Value / 1e6
			memMeasured += mem.Value
			memUsed += usedMem.Value
		}
	}
	for _, vm := range v.vms {
		if vm.Attributes["template"] == true {
			count["vm.template_count"]++
			continue
		}
		count["vm.count"]++
		switch attrText(*vm, "state") {
		case string(types.VirtualMachinePowerStatePoweredOn):
			count["vm.powered_on_count"]++
		case string(types.VirtualMachinePowerStatePoweredOff):
			count["vm.powered_off_count"]++
		case string(types.VirtualMachinePowerStateSuspended):
			count["vm.suspended_count"]++
		}
	}
	var withCapacity, accessibleWithCapacity, storageTotal, storageCapacity, storageFree float64
	for _, d := range v.stores {
		accessible := d.Attributes["accessible"] == true
		if accessible {
			count["datastore.accessible_count"]++
		} else {
			count["datastore.inaccessible_count"]++
		}
		capacity, hasCap := d.Metrics["storage.capacity"]
		free, hasFree := d.Metrics["storage.free"]
		if !hasCap || !hasFree {
			continue
		}
		withCapacity++
		storageTotal += capacity.Value
		if accessible {
			accessibleWithCapacity++
			storageCapacity += capacity.Value
			storageFree += min(free.Value, capacity.Value)
		}
	}
	for _, n := range v.networks {
		switch attrText(*n, "network_type") {
		case "Network":
			count["network.standard_count"]++
		case "DistributedVirtualPortgroup":
			count["network.distributed_portgroup_count"]++
		case "OpaqueNetwork":
			count["network.opaque_count"]++
		}
	}
	for key, value := range count {
		center.Metrics[key] = gauge(value, "1")
	}
	center.Metrics["host.measured_count"] = gauge(measured, "1")
	if withHardware > 0 {
		center.Metrics["cpu.capacity_total"] = gauge(cpuTotal, "MHz")
		center.Metrics["memory.capacity_total"] = gauge(memTotal, "By")
	}
	if measured > 0 {
		center.Metrics["cpu.capacity"] = gauge(cpuMeasured, "MHz")
		center.Metrics["cpu.used"] = gauge(cpuUsed, "MHz")
		center.Metrics["memory.capacity"] = gauge(memMeasured, "By")
		center.Metrics["memory.used"] = gauge(memUsed, "By")
	}
	if withCapacity > 0 {
		center.Metrics["storage.capacity_total"] = gauge(storageTotal, "By")
	}
	if accessibleWithCapacity > 0 {
		center.Metrics["storage.capacity"] = gauge(storageCapacity, "By")
		center.Metrics["storage.free"] = gauge(storageFree, "By")
	}
}

// uplinkSeries maps the NIC series to the uplink metrics; a summation counter is a count over the
// host's perf window and is reported per second.
var uplinkSeries = []struct {
	key, out, unit string
	rate           bool
}{
	{"net.received", "received", "KiBy/s", false},
	{"net.transmitted", "transmitted", "KiBy/s", false},
	{"net.errors_rx", "errors_rx", "1/s", true},
	{"net.errors_tx", "errors_tx", "1/s", true},
	{"net.dropped_rx", "dropped_rx", "1/s", true},
	{"net.dropped_tx", "dropped_tx", "1/s", true},
}

// uplinks sums the physical NICs of the connected hosts.
func (v *vcenterInventory) uplinks() (hostmonitor.Record, bool) {
	row := newRecord("vsphere:vcenter:uplinks", "vcenter_uplinks")
	connected, window := map[string]bool{}, map[string]float64{}
	for _, h := range v.hosts {
		if attrText(*h, "connection_state") == string(types.HostSystemConnectionStateConnected) {
			connected[h.ID] = true
			window[h.ID] = perfIntervalSeconds
			if seconds, ok := h.Attributes["perf_window_seconds"].(int); ok && seconds > 0 {
				window[h.ID] = float64(seconds)
			}
		}
	}
	if len(connected) == 0 {
		return row, false
	}
	withInventory, reporting := map[string]bool{}, map[string]bool{}
	var nics, up float64
	sums, reported := map[string]float64{}, map[string]bool{}
	for _, n := range v.nics {
		host := attrText(*n, "host")
		if !connected[host] {
			continue
		}
		withInventory[host] = true
		nics++
		if m := n.Metrics["link_up"]; m.Value == 1 {
			up++
		}
		for _, s := range uplinkSeries {
			if m, ok := n.Metrics[s.key]; ok {
				reporting[host], reported[s.key] = true, true
				if s.rate {
					m.Value /= window[host]
				}
				sums[s.key] += m.Value
			}
		}
	}
	row.Metrics["hosts_connected"] = gauge(float64(len(connected)), "1")
	row.Metrics["hosts_reporting"] = gauge(float64(len(reporting)), "1")
	if len(withInventory) > 0 {
		row.Metrics["nic_count"] = gauge(nics, "1")
		row.Metrics["nic_up_count"] = gauge(up, "1")
	}
	switch {
	case len(reporting) == 0:
		row.Attributes["reason"] = "no_physical_nic_series"
	case len(reporting) < len(connected):
		row.Attributes["reason"] = "partial"
	}
	if len(reporting) == 0 && len(withInventory) == 0 {
		return row, true
	}
	for _, s := range uplinkSeries {
		if reported[s.key] {
			row.Metrics[s.out] = gauge(sums[s.key], s.unit)
		}
	}
	return row, true
}

// alarms reads the triggered alarms of the whole inventory and names their alarm and entity.
func (v *vcenterInventory) alarms(ctx context.Context, c *vim25.Client, center *hostmonitor.Record) []hostmonitor.Record {
	pc := property.DefaultCollector(c)
	var root mo.Folder
	if err := pc.RetrieveOne(ctx, c.ServiceContent.RootFolder, []string{"triggeredAlarmState"}, &root); err != nil {
		return nil
	}
	names := map[string]string{}
	var refs []types.ManagedObjectReference
	for _, s := range root.TriggeredAlarmState {
		if _, seen := names[s.Alarm.Value]; !seen && s.Alarm.Value != "" {
			names[s.Alarm.Value] = ""
			refs = append(refs, s.Alarm)
		}
	}
	if len(refs) > 0 {
		var alarms []mo.Alarm
		if pc.Retrieve(ctx, refs, []string{"info.name"}, &alarms) == nil {
			for _, a := range alarms {
				names[a.Self.Value] = a.Info.Name
			}
		}
	}
	var out []hostmonitor.Record
	var critical, warning float64
	for _, s := range root.TriggeredAlarmState {
		if s.Key == "" && s.Alarm.Value == "" {
			continue
		}
		row := newRecord("vsphere:alarm:"+s.Key, "alarm")
		row.Metrics["active"] = gauge(1, "1")
		setAttr(row, "key", s.Key)
		setAttr(row, "alarm_moref", s.Alarm.Value)
		setAttr(row, "name", names[s.Alarm.Value])
		setAttr(row, "severity", string(s.OverallStatus))
		setAttr(row, "entity_moref", s.Entity.Value)
		setAttr(row, "entity_type", s.Entity.Type)
		setAttr(row, "entity_name", v.objects[s.Entity.Value].name)
		row.Attributes["triggered_at"] = s.Time.UTC().Format(time.RFC3339Nano)
		if s.Acknowledged != nil {
			row.Attributes["acknowledged"] = *s.Acknowledged
		}
		switch strings.ToLower(string(s.OverallStatus)) {
		case "red":
			critical++
		case "yellow":
			warning++
		}
		out = append(out, row)
	}
	center.Metrics["alarm.count"] = gauge(float64(len(out)), "1")
	center.Metrics["alarm.critical_count"] = gauge(critical, "1")
	center.Metrics["alarm.warning_count"] = gauge(warning, "1")
	return out
}

// vcenterCursor is the event and task watermark, kept in the task cursor so it advances only
// after the batch that counted the window was delivered.
type vcenterCursor struct {
	EventKey  int32     `json:"event_key,omitempty"`
	EventTime time.Time `json:"event_time,omitzero"`
	TaskTime  time.Time `json:"task_time,omitzero"`
	TaskKeys  []string  `json:"task_keys,omitempty"`
}

var eventCategories = struct {
	sync.Mutex
	byCenter map[string]map[string]string
}{byCenter: map[string]map[string]string{}}

func windowRecord(id, kind string, begin time.Time, seconds float64, truncated, first bool) hostmonitor.Record {
	row := newRecord(id, kind)
	row.Attributes["window_start"] = begin.UTC().Format(time.RFC3339Nano)
	row.Attributes["truncated"] = truncated
	row.Attributes["first"] = first
	row.Metrics["window"] = gauge(max(seconds, 0), "s")
	return row
}

// events counts the events logged since the watermark by category. Event keys only grow, so a key
// at or below the watermark was counted before.
func (v *vcenterInventory) events(ctx context.Context, c *vim25.Client, cursor *vcenterCursor) ([]hostmonitor.Record, time.Time) {
	now := time.Now()
	em := c.ServiceContent.EventManager
	if em == nil {
		return nil, now
	}
	var manager mo.EventManager
	paths := []string{"latestEvent"}
	eventCategories.Lock()
	categories := eventCategories.byCenter[v.about.InstanceUuid]
	eventCategories.Unlock()
	if categories == nil {
		paths = append(paths, "description.eventInfo")
	}
	if property.DefaultCollector(c).RetrieveOne(ctx, *em, paths, &manager) != nil || manager.LatestEvent == nil {
		return nil, now
	}
	if categories == nil {
		categories = map[string]string{}
		for _, info := range manager.Description.EventInfo {
			categories[info.Key] = strings.ToLower(info.Category)
		}
		if len(categories) > 0 {
			eventCategories.Lock()
			eventCategories.byCenter[v.about.InstanceUuid] = categories
			eventCategories.Unlock()
		}
	}
	latest := manager.LatestEvent.GetEvent()
	now = latest.CreatedTime
	first := cursor.EventTime.IsZero()
	begin, minKey := cursor.EventTime, cursor.EventKey
	if first {
		begin, minKey = now.Add(-vcenterFirstWindow), 0
	}
	counts := map[string]float64{"count": 0, "info_count": 0, "warning_count": 0, "error_count": 0, "user_count": 0, "unclassified_count": 0, "auth_failure_count": 0}
	maxKey, maxTime, truncated := minKey, begin, false
	if latest.Key > minKey {
		collector, err := methods.CreateCollectorForEvents(ctx, c, &types.CreateCollectorForEvents{This: *em,
			Filter: types.EventFilterSpec{Time: &types.EventFilterSpecByTime{BeginTime: &begin}, DisableFullMessage: types.NewBool(true)}})
		if err != nil {
			return nil, now
		}
		defer destroyCollector(c, collector.Returnval)
		if _, err = methods.RewindCollector(ctx, c, &types.RewindCollector{This: collector.Returnval}); err != nil {
			return nil, now
		}
		for page := 0; ; page++ {
			if page == vcenterMaxPages {
				truncated = true
				break
			}
			read, err := methods.ReadNextEvents(ctx, c, &types.ReadNextEvents{This: collector.Returnval, MaxCount: vcenterEventPage})
			if err != nil {
				return nil, now
			}
			for _, base := range read.Returnval {
				e := base.GetEvent()
				if e.Key <= minKey {
					continue
				}
				if e.Key > maxKey {
					maxKey, maxTime = e.Key, e.CreatedTime
				}
				counts["count"]++
				name, typeID, category := typeName(base), "", categories[typeName(base)]
				switch ev := base.(type) {
				case *types.EventEx:
					typeID = ev.EventTypeId
					if ev.Severity != "" {
						category = strings.ToLower(ev.Severity)
					}
				case *types.ExtendedEvent:
					typeID = ev.EventTypeId
				}
				switch category {
				case "info", "warning", "error", "user":
					counts[category+"_count"]++
				default:
					counts["unclassified_count"]++
				}
				lowerID := strings.ToLower(typeID)
				if name == "BadUsernameSessionEvent" || strings.Contains(lowerID, "loginfailure") || strings.Contains(lowerID, "badusername") {
					counts["auth_failure_count"]++
				}
			}
			if len(read.Returnval) < vcenterEventPage {
				break
			}
		}
	}
	row := windowRecord("vsphere:vcenter:events", "vcenter_events", begin, now.Sub(begin).Seconds(), truncated, first)
	for key, value := range counts {
		row.Metrics[key] = gauge(value, "1")
	}
	if truncated {
		cursor.EventKey, cursor.EventTime = max(latest.Key, maxKey), now
	} else {
		cursor.EventKey, cursor.EventTime = maxKey, maxTime
	}
	return []hostmonitor.Record{row}, now
}

// tasks lists the tasks that failed since the watermark. Completion times are not unique, so the
// keys already counted at the watermark time are skipped.
func (v *vcenterInventory) tasks(ctx context.Context, c *vim25.Client, cursor *vcenterCursor, now time.Time) []hostmonitor.Record {
	tm := c.ServiceContent.TaskManager
	if tm == nil {
		return nil
	}
	first := cursor.TaskTime.IsZero()
	begin := cursor.TaskTime
	if first {
		begin = now.Add(-vcenterFirstWindow)
	}
	collector, err := methods.CreateCollectorForTasks(ctx, c, &types.CreateCollectorForTasks{This: *tm, Filter: types.TaskFilterSpec{
		Time:  &types.TaskFilterSpecByTime{TimeType: types.TaskFilterSpecTimeOptionCompletedTime, BeginTime: &begin},
		State: []types.TaskInfoState{types.TaskInfoStateError}}})
	if err != nil {
		return nil
	}
	defer destroyCollector(c, collector.Returnval)
	if _, err = methods.RewindCollector(ctx, c, &types.RewindCollector{This: collector.Returnval}); err != nil {
		return nil
	}
	seen := map[string]bool{}
	for _, key := range cursor.TaskKeys {
		seen[key] = true
	}
	var failed []types.TaskInfo
	truncated := false
	latest := begin
	for page := 0; ; page++ {
		if page == vcenterMaxPages {
			truncated = true
			break
		}
		read, err := methods.ReadNextTasks(ctx, c, &types.ReadNextTasks{This: collector.Returnval, MaxCount: vcenterTaskPage})
		if err != nil {
			return nil
		}
		for _, t := range read.Returnval {
			if seen[t.Key] || t.State != types.TaskInfoStateError {
				continue
			}
			seen[t.Key] = true
			failed = append(failed, t)
			if t.CompleteTime != nil && t.CompleteTime.After(latest) {
				latest = *t.CompleteTime
			}
		}
		if len(read.Returnval) < vcenterTaskPage {
			break
		}
	}
	row := windowRecord("vsphere:vcenter:tasks", "vcenter_tasks", begin, now.Sub(begin).Seconds(), truncated, first)
	row.Metrics["failed_count"] = gauge(float64(len(failed)), "1")
	out := []hostmonitor.Record{row}
	for _, t := range failed[:min(len(failed), vcenterFailedTasks)] {
		task := newRecord("vsphere:task:"+t.Key, "failed_task")
		task.Metrics["failed"] = gauge(1, "1")
		task.Attributes["key"] = t.Key
		setAttr(task, "description_id", t.DescriptionId)
		setAttr(task, "entity_name", t.EntityName)
		if t.CompleteTime != nil {
			task.Attributes["complete_time"] = t.CompleteTime.UTC().Format(time.RFC3339Nano)
		}
		if t.Error != nil && t.Error.Fault != nil {
			task.Attributes["fault"] = typeName(t.Error.Fault)
		}
		out = append(out, task)
	}
	if truncated {
		latest = now
	}
	cursor.TaskTime, cursor.TaskKeys = latest, nil
	for _, t := range failed {
		if t.CompleteTime != nil && t.CompleteTime.Equal(latest) {
			cursor.TaskKeys = append(cursor.TaskKeys, t.Key)
		}
	}
	sort.Strings(cursor.TaskKeys)
	return out
}

func destroyCollector(c *vim25.Client, ref types.ManagedObjectReference) {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	_, _ = methods.DestroyCollector(ctx, c, &types.DestroyCollector{This: ref})
}

func readCursor(raw json.RawMessage) vcenterCursor {
	var cursor vcenterCursor
	if len(raw) > 0 {
		_ = json.Unmarshal(raw, &cursor)
	}
	return cursor
}

// guestStale is how long a VM guest address stays offered to discovery after a vCenter last
// reported it, as the C++ vmGuestMonitoring staleMinutes.
const guestStale = time.Hour

var guestVMs = struct {
	sync.Mutex
	byTarget map[string]guestList
}{byTarget: map[string]guestList{}}

type guestList struct {
	vms  []hostmonitor.VMGuest
	seen time.Time
}

// GuestVMs lists the running Windows and Linux VMs, with VMware Tools and an IPv4 guest address,
// that a vCenter reported within guestStale. Discovery checks their addresses like listed hosts.
func GuestVMs() []hostmonitor.VMGuest {
	guestVMs.Lock()
	defer guestVMs.Unlock()
	var out []hostmonitor.VMGuest
	for _, id := range slices.Sorted(maps.Keys(guestVMs.byTarget)) {
		list := guestVMs.byTarget[id]
		if time.Since(list.seen) > guestStale {
			delete(guestVMs.byTarget, id)
			continue
		}
		out = append(out, list.vms...)
	}
	return out
}

// guests marks the VMs whose guest OS the Windows and Linux collectors can monitor (guest_target)
// and offers them to discovery. The vCenter's own appliance VM is left out.
func (v *vcenterInventory) guests(vms []*hostmonitor.Record, appliance []hostmonitor.Record) {
	center := hostmonitor.AddressHost(v.target.Address)
	applianceVM := ""
	if len(appliance) > 0 {
		applianceVM = attrText(appliance[0], "vm_moref")
	}
	var list []hostmonitor.VMGuest
	for _, vm := range vms {
		ips := attrStrings(*vm, "guest_ips")
		if ip := net.ParseIP(attrText(*vm, "guest_ip")); len(ips) == 0 && ip.To4() != nil {
			ips = []string{ip.String()}
		}
		family := attrText(*vm, "guest_family")
		hostname := attrText(*vm, "guest_hostname")
		if attrText(*vm, "instance_uuid") == "" || vm.Attributes["template"] == true || attrText(*vm, "state") != string(types.VirtualMachinePowerStatePoweredOn) ||
			attrText(*vm, "tools_status") != string(types.VirtualMachineToolsRunningStatusGuestToolsRunning) ||
			strings.Contains(strings.ToLower(attrText(*vm, "guest_id")), "vmkernel") || (family != "windowsGuest" && family != "linuxGuest") || len(ips) == 0 {
			continue
		}
		if attrText(*vm, "moref") == applianceVM || slices.Contains(ips, center) || hostname != "" && net.ParseIP(center) == nil && firstLabel(hostname) == firstLabel(center) {
			continue
		}
		vm.Attributes["guest_target"] = true
		vm.Attributes["guest_ips"] = ips
		if !hostmonitor.UsableHostname(hostname) {
			hostname = ""
		}
		list = append(list, hostmonitor.VMGuest{InstanceUUID: strings.ToLower(attrText(*vm, "instance_uuid")), Hostname: hostname, IPs: ips})
	}
	guestVMs.Lock()
	guestVMs.byTarget[v.target.ID] = guestList{list, time.Now()}
	guestVMs.Unlock()
}

// guestNetwork records a VM's IPv4 guest addresses, guest.ipAddress first, and its NICs' MACs with
// the addresses on each.
func guestNetwork(row hostmonitor.Record, nics []types.GuestNicInfo) {
	var ips []string
	if ip := net.ParseIP(attrText(row, "guest_ip")); ip.To4() != nil {
		ips = append(ips, ip.String())
	}
	var macs []any
	for _, n := range nics {
		var own []string
		for _, a := range n.IpAddress {
			if ip := net.ParseIP(a); ip.To4() != nil && !ip.IsLoopback() && !ip.IsLinkLocalUnicast() {
				own = append(own, ip.String())
				if !slices.Contains(ips, ip.String()) {
					ips = append(ips, ip.String())
				}
			}
		}
		if n.MacAddress != "" {
			macs = append(macs, map[string]any{"mac": strings.ToLower(n.MacAddress), "ips": own})
		}
	}
	if len(ips) > 0 {
		row.Attributes["guest_ips"] = ips
	}
	if len(macs) > 0 {
		row.Attributes["guest_nics"] = macs
	}
}

// guestMac is the appliance MAC from its VM's guest NICs when the appliance API gave none: the
// NIC carrying the monitored address, else the only usable MAC.
func guestMac(vm hostmonitor.Record, address string) string {
	nics, _ := vm.Attributes["guest_nics"].([]any)
	seen := map[string]bool{}
	for _, n := range nics {
		nic, _ := n.(map[string]any)
		mac, _ := nic["mac"].(string)
		if !usableMac(mac) {
			continue
		}
		if ips, _ := nic["ips"].([]string); slices.Contains(ips, address) {
			return mac
		}
		seen[mac] = true
	}
	if len(seen) == 1 {
		for mac := range seen {
			return mac
		}
	}
	return ""
}

// vsphereOwners records which vCenter target owns each ESXi host: Hosts holds, per vCenter target,
// the names (inventory name, DNS host name, VMkernel IPv4 addresses) of every host its last
// successful inventory listed, and Kinds says which vSphere targets are vCenters and which ESXi
// hosts. Both persist in the runner's state file, so ownership outlives restarts and vCenter
// outages; done marks the targets whose poll has ended in this process.
var vsphereOwners = struct {
	sync.Mutex
	ownership
	done    map[string]bool
	changed chan struct{}
}{ownership: ownership{Kinds: map[string]string{}, Hosts: map[string][]string{}}, done: map[string]bool{}, changed: make(chan struct{})}

type ownership struct {
	Kinds map[string]string   `json:"kinds,omitempty"`
	Hosts map[string][]string `json:"hosts,omitempty"`
}

// pendingWait bounds how long an ESXi target waits, before its sign-in, for a peer that may be its
// vCenter to report.
const pendingWait = 2 * time.Minute

func init() {
	hostmonitor.SaveVSphereOwnership = saveOwnership
	hostmonitor.RestoreVSphereOwnership = restoreOwnership
}

// ownersChanged wakes the waiting ESXi targets; the caller holds the lock.
func ownersChanged() {
	close(vsphereOwners.changed)
	vsphereOwners.changed = make(chan struct{})
}

func saveOwnership() json.RawMessage {
	vsphereOwners.Lock()
	defer vsphereOwners.Unlock()
	if len(vsphereOwners.Kinds) == 0 && len(vsphereOwners.Hosts) == 0 {
		return nil
	}
	data, err := json.Marshal(vsphereOwners.ownership)
	if err != nil {
		return nil
	}
	return data
}

// restoreOwnership keeps only what concerns the runner's vSphere targets, so a vCenter removed from
// monitoring owns nothing any more. What this process learned wins over the saved state.
func restoreOwnership(saved json.RawMessage, targets []string) {
	var file ownership
	if len(saved) > 0 {
		_ = json.Unmarshal(saved, &file)
	}
	vsphereOwners.Lock()
	defer vsphereOwners.Unlock()
	kept := ownership{Kinds: map[string]string{}, Hosts: map[string][]string{}}
	for _, id := range targets {
		for _, from := range []ownership{file, vsphereOwners.ownership} {
			if kind, ok := from.Kinds[id]; ok {
				kept.Kinds[id] = kind
			}
			if names, ok := from.Hosts[id]; ok {
				kept.Hosts[id] = names
			}
		}
	}
	vsphereOwners.ownership = kept
	ownersChanged()
}

// recordOwnership replaces what a vCenter owns with what its inventory just listed.
func recordOwnership(vcenter string, names []string) {
	vsphereOwners.Lock()
	defer vsphereOwners.Unlock()
	vsphereOwners.Kinds[vcenter] = "vcenter"
	vsphereOwners.Hosts[vcenter] = names
	ownersChanged()
}

// matchName is a name a host can be told apart by: an address, or a host name other than localhost.
func matchName(name string) bool {
	return net.ParseIP(name) != nil || hostmonitor.UsableHostname(name)
}

// ownerOf returns the vCenter target, other than the target itself, whose last inventory lists one of
// names; the caller holds the lock.
func ownerOf(self string, names []string) string {
	ids := slices.Sorted(maps.Keys(vsphereOwners.Hosts))
	for _, id := range ids {
		if id == self {
			continue
		}
		for _, owned := range vsphereOwners.Hosts[id] {
			for _, name := range names {
				if matchName(name) && sameName(owned, name) {
					return id
				}
			}
		}
	}
	return ""
}

func targetNames(target hostmonitor.Target) []string {
	return []string{hostmonitor.AddressHost(target.Address), target.Labels["hostname"]}
}

// VCenterOwner returns the vCenter target whose last inventory lists the address, or "".
func VCenterOwner(address string) string {
	vsphereOwners.Lock()
	defer vsphereOwners.Unlock()
	return ownerOf("", []string{address})
}

// pendingPeer reports a peer that may be a vCenter and has neither reported its hosts nor finished
// a poll; the caller holds the lock.
func pendingPeer(target hostmonitor.Target) bool {
	for _, peer := range target.VSpherePeers {
		_, listed := vsphereOwners.Hosts[peer]
		if peer != target.ID && vsphereOwners.Kinds[peer] != "esxi" && !listed && !vsphereOwners.done[peer] {
			return true
		}
	}
	return false
}

// AwaitVCenters waits, for up to pendingWait, until every target of ids that may be a vCenter has
// listed its hosts or ended a collection, so discovery does not log in to a host one of them manages.
func AwaitVCenters(ctx context.Context, ids []string) {
	wait, cancel := context.WithTimeout(ctx, pendingWait)
	defer cancel()
	peers := hostmonitor.Target{VSpherePeers: ids}
	for {
		vsphereOwners.Lock()
		pending, changed := pendingPeer(peers), vsphereOwners.changed
		vsphereOwners.Unlock()
		if !pending {
			return
		}
		select {
		case <-changed:
		case <-wait.Done():
			return
		}
	}
}

// admitVSphere runs before a vSphere sign-in, once the endpoint's about info says what it is. An
// ESXi host a monitored vCenter lists is left to that vCenter and never signed in to. While a peer
// that may be its vCenter has not reported, the host waits for it, for up to pendingWait.
func admitVSphere(ctx context.Context, target hostmonitor.Target, about types.AboutInfo) error {
	kind := "esxi"
	if isVCenter(about) {
		kind = "vcenter"
	} else if target.IsLocalVCenter() {
		return &hostmonitor.CollectionError{Code: "unsupported", Message: "The appliance's vSphere endpoint does not answer as a vCenter Server."}
	}
	vsphereOwners.Lock()
	if vsphereOwners.Kinds[target.ID] != kind {
		vsphereOwners.Kinds[target.ID] = kind
		ownersChanged()
	}
	vsphereOwners.Unlock()
	if kind == "vcenter" {
		return nil
	}
	limit := pendingWait
	if deadline, ok := ctx.Deadline(); ok {
		limit = min(limit, time.Until(deadline)/2)
	}
	wait, cancel := context.WithTimeout(ctx, limit)
	defer cancel()
	for {
		vsphereOwners.Lock()
		owner, pending, changed := ownerOf(target.ID, targetNames(target)), pendingPeer(target), vsphereOwners.changed
		vsphereOwners.Unlock()
		switch {
		case owner != "":
			return hostmonitor.ErrVCenterManaged
		case !pending:
			return nil
		}
		select {
		case <-changed:
		case <-wait.Done():
			if ctx.Err() != nil {
				return ctx.Err()
			}
			return hostmonitor.ErrVCenterPending
		}
	}
}

// managedHostNames lists the names every host of the vCenter answers to: its inventory name, its
// DNS host name and its VMkernel IPv4 addresses.
func managedHostNames(ctx context.Context, c *vim25.Client) ([]string, error) {
	hosts, err := view.NewManager(c).CreateContainerView(ctx, c.ServiceContent.RootFolder, []string{"HostSystem"}, true)
	if err != nil {
		return nil, err
	}
	defer func() {
		cleanup, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		_ = hosts.Destroy(cleanup)
	}()
	var contents []types.ObjectContent
	if err = hosts.Retrieve(ctx, []string{"HostSystem"}, []string{"name", "config.network.dnsConfig", "config.network.vnic"}, &contents); err != nil {
		return nil, err
	}
	names := []string{}
	for _, content := range contents {
		props := propertyMap(content)
		name, _ := props["name"].(string)
		found := append([]string{name}, vnicAddresses(props)...)
		if dns, ok := propValue[types.HostDnsConfig](props["config.network.dnsConfig"]); ok {
			found = append(found, dns.HostName)
		}
		for _, n := range found {
			if matchName(n) {
				names = append(names, strings.ToLower(n))
			}
		}
	}
	slices.Sort(names)
	return slices.Compact(names), nil
}

// collectVSphereTarget collects a vSphere target, vCenter or ESXi host. An ESXi host a monitored
// vCenter lists is left to that vCenter: no sign-in, and the poll reports it managed.
func collectVSphereTarget(ctx context.Context, req hostmonitor.Request, credentials transport.Credentials, executor transport.Executor) (hostmonitor.Result, error) {
	vsphereOwners.Lock()
	owner := ""
	if vsphereOwners.Kinds[req.Target.ID] != "vcenter" {
		owner = ownerOf(req.Target.ID, targetNames(req.Target))
	}
	vsphereOwners.Unlock()
	if owner != "" {
		return hostmonitor.Result{}, hostmonitor.ErrVCenterManaged
	}
	defer func() {
		vsphereOwners.Lock()
		vsphereOwners.done[req.Target.ID] = true
		ownersChanged()
		vsphereOwners.Unlock()
	}()
	return transport.WithCredentials(ctx, credentials, req.Target, func(credential transport.Credential) (hostmonitor.Result, error) {
		return collectVSphere(ctx, req, credential, executor)
	})
}
