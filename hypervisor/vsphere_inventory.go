package hypervisor

import (
	"fmt"
	"math"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/vmware/govmomi/vim25/types"

	hostmonitor "github.com/Ceburu-Systems-Inc/ceburu-host-monitor"
)

// Host properties beyond "summary" that only feed derived inventory records. A host that
// withholds one of them (permissions, disconnected) still yields its summary.
var hostConfigPaths = []string{
	"config.network.pnic", "config.network.vswitch", "config.network.portgroup", "config.network.vnic", "config.network.dnsConfig", "config.network.ipRouteConfig",
	"config.storageDevice.hostBusAdapter", "config.storageDevice.scsiLun", "config.storageDevice.multipathInfo",
	"runtime.healthSystemRuntime.systemHealthInfo.numericSensorInfo", "runtime.healthSystemRuntime.hardwareStatusInfo", "hardware.biosInfo", "hardware.systemInfo",
	"config.dateTimeInfo.timeZone.name", "config.dateTimeInfo.ntpConfig", "config.service.service", "config.firewall.defaultPolicy",
}

var optionalProperties = func() map[string]bool {
	m := map[string]bool{"guest.toolsVersion": true, "snapshot": true, "vm": true, "parent": true, "host": true, "summary.accessible": true, "guest.guestFamily": true, "guest.net": true}
	for _, p := range hostConfigPaths {
		m[p] = true
	}
	return m
}()

func requiredMissing(content types.ObjectContent) bool {
	for _, missing := range content.MissingSet {
		if !optionalProperties[missing.Path] {
			return true
		}
	}
	return false
}

const maxSnapshotDepth = 32

func newRecord(id, kind string) hostmonitor.Record {
	return hostmonitor.Record{ID: id, Attributes: map[string]any{"provider": "vsphere", "kind": kind}, Metrics: map[string]hostmonitor.Metric{}}
}

func setAttr(row hostmonitor.Record, key, value string) {
	if value != "" {
		row.Attributes[key] = value
	}
}

func typeName(v any) string {
	return strings.TrimPrefix(strings.TrimPrefix(fmt.Sprintf("%T", v), "*"), "types.")
}

func propertyMap(content types.ObjectContent) map[string]any {
	props := make(map[string]any, len(content.PropSet))
	for _, p := range content.PropSet {
		props[p.Name] = p.Val
	}
	return props
}

func boolGauge(ok bool) hostmonitor.Metric {
	if ok {
		return gauge(1, "1")
	}
	return gauge(0, "1")
}

// hostConfigRecords turns one host's network and storage configuration into inventory records
// and records the DNS identity on the host row itself.
func hostConfigRecords(content types.ObjectContent, host hostmonitor.Record) []hostmonitor.Record {
	props := propertyMap(content)
	prefix := host.ID + ":"
	var out []hostmonitor.Record

	if dns, ok := propValue[types.HostDnsConfig](props["config.network.dnsConfig"]); ok {
		setAttr(host, "hostname", dns.HostName)
		setAttr(host, "domain", dns.DomainName)
		setAttr(host, "dns_servers", strings.Join(dns.Address, ","))
		setAttr(host, "search_domains", strings.Join(dns.SearchDomain, ","))
	}
	if route, ok := propValue[types.HostIpRouteConfig](props["config.network.ipRouteConfig"]); ok {
		setAttr(host, "gateway", route.DefaultGateway)
	}
	hostHealth(props, host)
	hostSystemConfig(props, host)
	if v, ok := props["config.network.pnic"].(types.ArrayOfPhysicalNic); ok {
		for _, n := range v.PhysicalNic {
			row := newRecord(prefix+"nic:"+n.Device, "physical_nic")
			row.Attributes["host"] = host.ID
			row.Attributes["device"] = n.Device
			setAttr(row, "mac", n.Mac)
			setAttr(row, "driver", n.Driver)
			setAttr(row, "pci", n.Pci)
			row.Metrics["link_up"] = boolGauge(n.LinkSpeed != nil)
			if n.LinkSpeed != nil {
				row.Metrics["speed"] = gauge(float64(n.LinkSpeed.SpeedMb), "Mbit/s")
				row.Attributes["duplex"] = map[bool]string{true: "full", false: "half"}[n.LinkSpeed.Duplex]
			}
			out = append(out, row)
		}
	}
	if v, ok := props["config.network.vswitch"].(types.ArrayOfHostVirtualSwitch); ok {
		for _, s := range v.HostVirtualSwitch {
			row := newRecord(prefix+"vswitch:"+s.Name, "virtual_switch")
			row.Attributes["name"] = s.Name
			setAttr(row, "uplinks", strings.Join(s.Pnic, ","))
			row.Metrics["ports"] = gauge(float64(s.NumPorts), "1")
			row.Metrics["ports_available"] = gauge(float64(s.NumPortsAvailable), "1")
			if s.Mtu > 0 {
				row.Metrics["mtu"] = gauge(float64(s.Mtu), "By")
			}
			out = append(out, row)
		}
	}
	if v, ok := props["config.network.portgroup"].(types.ArrayOfHostPortGroup); ok {
		for _, g := range v.HostPortGroup {
			row := newRecord(prefix+"portgroup:"+g.Spec.Name, "port_group")
			row.Attributes["name"] = g.Spec.Name
			setAttr(row, "vswitch", g.Spec.VswitchName)
			row.Metrics["vlan"] = gauge(float64(g.Spec.VlanId), "1")
			out = append(out, row)
		}
	}
	if v, ok := props["config.network.vnic"].(types.ArrayOfHostVirtualNic); ok {
		for _, n := range v.HostVirtualNic {
			row := newRecord(prefix+"vmk:"+n.Device, "vmkernel_adapter")
			row.Attributes["device"] = n.Device
			setAttr(row, "portgroup", n.Portgroup)
			setAttr(row, "mac", n.Spec.Mac)
			row.Attributes["addressing"] = "static"
			if ip := n.Spec.Ip; ip != nil {
				setAttr(row, "ip", ip.IpAddress)
				setAttr(row, "netmask", ip.SubnetMask)
				if ip.Dhcp {
					row.Attributes["addressing"] = "dhcp"
				}
			}
			row.Metrics["mtu"] = gauge(float64(n.Spec.Mtu), "By")
			out = append(out, row)
		}
	}
	if v, ok := props["config.storageDevice.hostBusAdapter"].(types.ArrayOfHostHostBusAdapter); ok {
		for _, b := range v.HostHostBusAdapter {
			h := b.GetHostHostBusAdapter()
			row := newRecord(prefix+"hba:"+h.Device, "storage_adapter")
			row.Attributes["device"] = h.Device
			setAttr(row, "model", h.Model)
			setAttr(row, "driver", h.Driver)
			setAttr(row, "pci", h.Pci)
			setAttr(row, "hba_type", typeName(b))
			setAttr(row, "status", h.Status)
			if fc, ok := b.(*types.HostFibreChannelHba); ok {
				row.Attributes["wwn"] = fmt.Sprintf("%016x", uint64(fc.PortWorldWideName))
			}
			row.Metrics["online"] = boolGauge(strings.EqualFold(h.Status, "online"))
			out = append(out, row)
		}
	}
	luns := map[string]types.ScsiLun{}
	if v, ok := props["config.storageDevice.scsiLun"].(types.ArrayOfScsiLun); ok {
		for _, b := range v.ScsiLun {
			l := b.GetScsiLun()
			luns[l.Key] = *l
			row := newRecord(prefix+"lun:"+l.CanonicalName, "scsi_lun")
			row.Attributes["canonical_name"] = l.CanonicalName
			setAttr(row, "display_name", l.DisplayName)
			setAttr(row, "vendor", strings.TrimSpace(l.Vendor))
			setAttr(row, "model", strings.TrimSpace(l.Model))
			setAttr(row, "lun_type", l.DeviceType)
			if disk, ok := b.(*types.HostScsiDisk); ok && disk.Ssd != nil {
				row.Attributes["ssd"] = *disk.Ssd
			}
			setAttr(row, "state", strings.Join(l.OperationalState, ","))
			row.Metrics["ok"] = boolGauge(len(l.OperationalState) > 0 && strings.EqualFold(l.OperationalState[0], "ok"))
			out = append(out, row)
		}
	}
	if mp, ok := props["config.storageDevice.multipathInfo"].(types.HostMultipathInfo); ok {
		for _, lu := range mp.Lun {
			lun, found := luns[lu.Lun]
			if !found {
				lun, found = luns[lu.Id]
			}
			id := lu.Id
			if found && lun.CanonicalName != "" {
				id = lun.CanonicalName
			}
			row := newRecord(prefix+"multipath:"+id, "multipath")
			row.Attributes["lun"] = id
			if found {
				setAttr(row, "name", lun.DisplayName)
			}
			if lu.Policy != nil {
				setAttr(row, "policy", lu.Policy.GetHostMultipathInfoLogicalUnitPolicy().Policy)
			}
			active := 0
			paths := make([]any, 0, len(lu.Path))
			for _, p := range lu.Path {
				if strings.EqualFold(p.PathState, "active") {
					active++
				}
				path := map[string]any{"name": p.Name, "adapter": p.Adapter, "state": p.PathState}
				if p.Transport != nil {
					path["transport"] = transportAlias(typeName(p.Transport))
				}
				paths = append(paths, path)
			}
			row.Attributes["paths"] = paths
			row.Metrics["active_paths"] = gauge(float64(active), "1")
			row.Metrics["total_paths"] = gauge(float64(len(lu.Path)), "1")
			out = append(out, row)
		}
	}
	return out
}

// propValue reads a property the collector may hand back by value or by pointer.
func propValue[T any](v any) (T, bool) {
	switch x := v.(type) {
	case T:
		return x, true
	case *T:
		if x != nil {
			return *x, true
		}
	}
	var zero T
	return zero, false
}

func elementKey(d types.BaseElementDescription) string {
	if d == nil {
		return ""
	}
	return d.GetElementDescription().Key
}

// hostHealth records the numeric sensors, the component status groups and the BIOS/system
// identity on the host row; "health_collected" says any of them was readable.
func hostHealth(props map[string]any, host hostmonitor.Record) {
	if v, ok := propValue[types.ArrayOfHostNumericSensorInfo](props["runtime.healthSystemRuntime.systemHealthInfo.numericSensorInfo"]); ok {
		host.Attributes["health_collected"] = true
		sensors := make([]any, 0, len(v.HostNumericSensorInfo))
		for _, s := range v.HostNumericSensorInfo {
			kind := strings.ToLower(s.SensorType)
			if kind == "" {
				kind = "other"
			}
			sensors = append(sensors, map[string]any{"name": s.Name, "type": kind, "unit": s.BaseUnits, "health": elementKey(s.HealthState),
				"reading": float64(s.CurrentReading) * math.Pow10(int(s.UnitModifier))})
		}
		host.Attributes["sensors"] = sensors
	}
	if v, ok := propValue[types.HostHardwareStatusInfo](props["runtime.healthSystemRuntime.hardwareStatusInfo"]); ok {
		host.Attributes["health_collected"] = true
		var components []any
		add := func(group string, e types.HostHardwareElementInfo) {
			components = append(components, map[string]any{"group": group, "name": e.Name, "status": elementKey(e.Status)})
		}
		for _, e := range v.MemoryStatusInfo {
			add("memory", *e.GetHostHardwareElementInfo())
		}
		for _, e := range v.CpuStatusInfo {
			add("cpu", *e.GetHostHardwareElementInfo())
		}
		for _, e := range v.StorageStatusInfo {
			add("storage", e.HostHardwareElementInfo)
		}
		host.Attributes["components"] = components
	}
	if bios, ok := propValue[types.HostBIOSInfo](props["hardware.biosInfo"]); ok {
		host.Attributes["health_collected"] = true
		setAttr(host, "bios_version", bios.BiosVersion)
		if bios.ReleaseDate != nil {
			host.Attributes["bios_release_date"] = bios.ReleaseDate.UTC().Format(time.RFC3339)
		}
	}
	if sys, ok := propValue[types.HostSystemInfo](props["hardware.systemInfo"]); ok {
		host.Attributes["health_collected"] = true
		setAttr(host, "system_vendor", sys.Vendor)
		setAttr(host, "system_model", sys.Model)
		setAttr(host, "system_serial", sys.SerialNumber)
	}
}

// hostSystemConfig records time, NTP, service and firewall configuration on the host row.
func hostSystemConfig(props map[string]any, host hostmonitor.Record) {
	if tz, ok := props["config.dateTimeInfo.timeZone.name"].(string); ok {
		setAttr(host, "timezone", tz)
	}
	if ntp, ok := propValue[types.HostNtpConfig](props["config.dateTimeInfo.ntpConfig"]); ok {
		var servers []string
		for _, s := range ntp.Server {
			if s != "" {
				servers = append(servers, s)
			}
		}
		setAttr(host, "ntp_servers", strings.Join(servers, ","))
		host.Attributes["ntp_configured"] = len(servers) > 0
	}
	if v, ok := propValue[types.ArrayOfHostService](props["config.service.service"]); ok {
		list := slices.Clone(v.HostService)
		sort.SliceStable(list, func(i, j int) bool {
			if list[i].Running != list[j].Running {
				return list[i].Running
			}
			return strings.ToLower(list[i].Label) < strings.ToLower(list[j].Label)
		})
		services := make([]any, 0, len(list))
		for _, s := range list {
			if s.Key == "ntpd" && s.Running {
				host.Attributes["ntp_running"] = true
			}
			services = append(services, map[string]any{"key": s.Key, "label": s.Label, "policy": s.Policy, "required": s.Required, "running": s.Running})
		}
		host.Attributes["services"] = services
	}
	if fw, ok := propValue[types.HostFirewallDefaultPolicy](props["config.firewall.defaultPolicy"]); ok && (fw.IncomingBlocked != nil || fw.OutgoingBlocked != nil) {
		host.Attributes["firewall_incoming_blocked"] = fw.IncomingBlocked != nil && *fw.IncomingBlocked
		host.Attributes["firewall_outgoing_blocked"] = fw.OutgoingBlocked != nil && *fw.OutgoingBlocked
	}
}

func transportAlias(name string) string {
	core := strings.TrimSuffix(strings.TrimSuffix(strings.TrimPrefix(name, "Host"), "Transport"), "Target")
	lower := strings.ToLower(core)
	for _, a := range [][2]string{{"serialattached", "sas"}, {"internetscsi", "iscsi"}, {"fibrechanneloverethernet", "fcoe"}, {"fibrechannel", "fc"}, {"parallelscsi", "parallel"}, {"blockadapter", "block"}} {
		if lower == a[0] {
			return a[1]
		}
	}
	return lower
}

// snapshotRecords emits one record per snapshot in the VM's tree. The owning VM's identity
// rides on each so the backend can join a snapshot back to its VM.
func snapshotRecords(content types.ObjectContent, vm hostmonitor.Record) ([]hostmonitor.Record, int) {
	var info types.VirtualMachineSnapshotInfo
	switch v := propertyMap(content)["snapshot"].(type) {
	case types.VirtualMachineSnapshotInfo:
		info = v
	case *types.VirtualMachineSnapshotInfo:
		info = *v
	default:
		return nil, 0
	}
	var out []hostmonitor.Record
	var walk func(nodes []types.VirtualMachineSnapshotTree, depth int)
	walk = func(nodes []types.VirtualMachineSnapshotTree, depth int) {
		for _, n := range nodes {
			row := newRecord(vm.ID+":snapshot:"+strconv.Itoa(int(n.Id)), "vm_snapshot")
			for _, k := range []string{"name", "uuid", "instance_uuid", "moref", "guest_os", "guest_ip", "state"} {
				if v, ok := vm.Attributes[k]; ok {
					row.Attributes["vm_"+k] = v
				}
			}
			row.Attributes["snapshot_id"] = strconv.Itoa(int(n.Id))
			setAttr(row, "snapshot_moref", n.Snapshot.Value)
			row.Attributes["snapshot_name"] = n.Name
			setAttr(row, "snapshot_description", n.Description)
			setAttr(row, "snapshot_state", string(n.State))
			row.Attributes["snapshot_created_at"] = n.CreateTime.UTC().Format(time.RFC3339)
			row.Attributes["snapshot_quiesced"] = n.Quiesced
			row.Attributes["snapshot_is_current"] = info.CurrentSnapshot != nil && *info.CurrentSnapshot == n.Snapshot
			row.Metrics["present"] = gauge(1, "1")
			out = append(out, row)
			if depth < maxSnapshotDepth {
				walk(n.ChildSnapshotList, depth+1)
			}
		}
	}
	walk(info.RootSnapshotList, 0)
	return out, len(out)
}
