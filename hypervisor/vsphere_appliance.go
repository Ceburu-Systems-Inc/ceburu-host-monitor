package hypervisor

import (
	"bytes"
	"context"
	"crypto/tls"
	_ "embed"
	"encoding/json"
	"errors"
	"maps"
	"math"
	"net"
	"net/http"
	"net/url"
	"os"
	"runtime"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/vmware/govmomi/vapi/rest"
	"github.com/vmware/govmomi/vim25"
	"github.com/vmware/govmomi/vim25/soap"
	"github.com/vmware/govmomi/vim25/types"

	hostmonitor "github.com/Ceburu-Systems-Inc/ceburu-host-monitor"
	"github.com/Ceburu-Systems-Inc/ceburu-host-monitor/transport"
)

const (
	applianceStatsWindow = 20 * time.Minute
	applianceStatsChunk  = 20
)

// applianceSession is a vCenter appliance API session kept between polls, as the C++ client keeps
// its token, and replaced after sessionMaxAge.
type applianceSession struct {
	id      string
	api     bool
	created time.Time
}

var applianceSessions = struct {
	sync.Mutex
	byKey map[string]applianceSession
}{byKey: map[string]applianceSession{}}

type appliance struct {
	rc   *rest.Client
	user *url.Userinfo
	applianceSession
}

func (a *appliance) signIn(ctx context.Context) error {
	if a.id != "" {
		a.logout(ctx)
	}
	req := a.rc.Resource("/api/session").Request(http.MethodPost)
	password, _ := a.user.Password()
	req.SetBasicAuth(a.user.Username(), password)
	var id string
	err := a.rc.Do(ctx, req, &id)
	a.api = err == nil
	if rest.IsStatusError(err, http.StatusNotFound) {
		if err = a.rc.Login(ctx, a.user); err == nil {
			id = a.rc.SessionID()
		}
	}
	if err != nil {
		return err
	}
	if id == "" {
		return errors.New("appliance API sign-in returned no session id")
	}
	a.rc.SessionID(id)
	a.id, a.created = id, time.Now()
	return nil
}

func (a *appliance) logout(ctx context.Context) {
	path := "/com/vmware/cis/session"
	if a.api {
		path = "/api/session"
	}
	_ = a.rc.Do(ctx, a.rc.Resource(path).Request(http.MethodDelete), nil)
	a.id = ""
	a.rc.SessionID("")
}

// get reads one appliance resource on the session's API family, signing in again once when the
// server has dropped the session.
func (a *appliance) get(ctx context.Context, path string, query url.Values, out any) error {
	for attempt := 0; ; attempt++ {
		if a.id == "" || time.Since(a.created) >= sessionMaxAge {
			if err := a.signIn(ctx); err != nil {
				return err
			}
		}
		prefix := "/"
		if a.api {
			prefix = "/api/"
		}
		req := a.rc.Resource(prefix + path).Request(http.MethodGet)
		req.URL.RawQuery = query.Encode()
		err := a.rc.Do(ctx, req, out)
		if attempt == 0 && rest.IsStatusError(err, http.StatusUnauthorized) {
			a.id = ""
			continue
		}
		return err
	}
}

type applianceItem struct {
	ID       string `json:"id"`
	Units    string `json:"units"`
	Instance string `json:"instance"`
}

type applianceSeries struct {
	Name string `json:"name"`
	Data []any  `json:"data"`
}

type applianceInterface struct {
	Name string `json:"name"`
	Mac  string `json:"mac"`
	IPv4 *struct {
		Address string `json:"address"`
	} `json:"ipv4"`
	IPv6 *struct {
		Addresses []struct {
			Address string `json:"address"`
		} `json:"addresses"`
	} `json:"ipv6"`
}

// applianceRecords reads the vCenter appliance API: uptime, vCenter services, the monitoring
// statistics, and the network identity, and matches the appliance's own VM in vms. Each part that
// fails is left out; a failed sign-in yields nothing.
func (v *vcenterInventory) applianceRecords(ctx context.Context, c *vim25.Client, key string, user *url.Userinfo, vms []*hostmonitor.Record) []hostmonitor.Record {
	a := &appliance{rc: rest.NewClient(c), user: user}
	applianceSessions.Lock()
	a.applianceSession = applianceSessions.byKey[key]
	delete(applianceSessions.byKey, key)
	applianceSessions.Unlock()
	a.rc.SessionID(a.id)
	defer func() {
		if a.id == "" {
			return
		}
		applianceSessions.Lock()
		applianceSessions.byKey[key] = a.applianceSession
		applianceSessions.Unlock()
	}()
	if a.id == "" || time.Since(a.created) >= sessionMaxAge {
		if err := a.signIn(ctx); err != nil {
			return nil
		}
	}
	center := newRecord("vsphere:appliance", "appliance")
	var out []hostmonitor.Record
	var uptime float64
	if a.get(ctx, "appliance/system/uptime", nil, &uptime) == nil && uptime > 0 {
		center.Metrics["uptime"] = gauge(math.Floor(uptime), "s")
	}
	var services json.RawMessage
	if a.get(ctx, "vcenter/services", nil, &services) == nil {
		out = append(out, applianceServices(services)...)
	}
	var items []applianceItem
	if a.get(ctx, "appliance/monitoring", nil, &items) == nil {
		out = append(out, applianceStats(items, a.query(ctx, items), center)...)
	}
	var interfaces []applianceInterface
	_ = a.get(ctx, "appliance/networking/interfaces", nil, &interfaces)
	var hostname string
	_ = a.get(ctx, "appliance/networking/dns/hostname", nil, &hostname)
	setAttr(center, "hostname", hostname)
	target := hostmonitor.AddressHost(v.target.Address)
	setAttr(center, "mac", applianceMac(interfaces, target))
	addresses := []string{target, v.about.Name}
	for _, nic := range interfaces {
		if nic.IPv4 != nil {
			addresses = append(addresses, nic.IPv4.Address)
		}
		if nic.IPv6 != nil {
			for _, ip := range nic.IPv6.Addresses {
				addresses = append(addresses, ip.Address)
			}
		}
	}
	if vm := applianceVM(vms, addresses, hostname); vm != nil {
		center.Attributes["vm_moref"] = attrText(*vm, "moref")
		if attrText(center, "mac") == "" {
			setAttr(center, "mac", guestMac(*vm, target))
		}
		for _, name := range []string{"disk.read", "disk.write", "disk.read_iops", "disk.write_iops"} {
			if m, ok := vm.Metrics[name]; ok {
				center.Metrics[name] = m
			}
		}
	}
	return append([]hostmonitor.Record{center}, out...)
}

// query reads the latest five-minute averages of the usable statistics, twenty names a request.
func (a *appliance) query(ctx context.Context, items []applianceItem) []applianceSeries {
	var names []string
	for _, item := range items {
		if applianceRole(item).usable() {
			names = append(names, item.ID)
		}
	}
	now := time.Now().UTC()
	start, end := now.Add(-applianceStatsWindow).Format("2006-01-02T15:04:05.000Z"), now.Format("2006-01-02T15:04:05.000Z")
	values := func(prefix string, chunk []string) url.Values {
		q := url.Values{prefix + "interval": {"MINUTES5"}, prefix + "function": {"AVG"}, prefix + "start_time": {start}, prefix + "end_time": {end}}
		q[prefix+"names"] = chunk
		return q
	}
	var series []applianceSeries
	for i := 0; i < len(names); i += applianceStatsChunk {
		chunk := names[i:min(i+applianceStatsChunk, len(names))]
		prefix := "item."
		if a.api {
			prefix = ""
		}
		var page []applianceSeries
		err := a.get(ctx, "appliance/monitoring/query", values(prefix, chunk), &page)
		if a.api && rest.IsStatusError(err, http.StatusBadRequest) {
			// Some builds expect the request-structure prefix on the current family too.
			err = a.get(ctx, "appliance/monitoring/query", values("item.", chunk), &page)
		}
		if err == nil {
			series = append(series, page...)
		}
	}
	return series
}

func applianceServices(raw json.RawMessage) []hostmonitor.Record {
	type service struct {
		State       string `json:"state"`
		Health      string `json:"health"`
		StartupType string `json:"startup_type"`
	}
	byID := map[string]service{}
	if json.Unmarshal(raw, &byID) != nil {
		var list []struct {
			Key   string  `json:"key"`
			Value service `json:"value"`
		}
		if json.Unmarshal(raw, &list) != nil {
			return nil
		}
		for _, entry := range list {
			byID[entry.Key] = entry.Value
		}
	}
	ids := make([]string, 0, len(byID))
	for id := range byID {
		if id != "" {
			ids = append(ids, id)
		}
	}
	sort.Strings(ids)
	out := make([]hostmonitor.Record, 0, len(ids))
	for _, id := range ids {
		s := byID[id]
		out = append(out, serviceRecord(id, s.State, s.Health, s.StartupType))
	}
	return out
}

// serviceRecord is one vCenter service: up when its state is STARTED.
func serviceRecord(name, state, health, startupType string) hostmonitor.Record {
	r := newRecord("vsphere:service:"+name, "appliance_service")
	r.Attributes["name"] = name
	setAttr(r, "state", state)
	setAttr(r, "health", health)
	setAttr(r, "startup_type", startupType)
	up := 0.0
	if strings.EqualFold(state, "STARTED") {
		up = 1
	}
	r.Metrics["up"] = gauge(up, "1")
	return r
}

type statKind int

const (
	statNone statKind = iota
	statCPU
	statMemTotal
	statMemUsed
	statMemUtil
	statSwapTotal
	statSwapUsed
	statSwapUtil
	statFsTotal
	statFsUsed
	statFsUtil
	statNet
)

type statRole struct {
	kind      statKind
	key, name string
	netKey    string
}

func (r statRole) usable() bool { return r.kind != statNone }

func applianceUnit(unit string) string {
	unit = strings.ToLower(unit)
	if strings.HasPrefix(unit, "com.vmware.") {
		unit = unit[strings.LastIndex(unit, ".")+1:]
	}
	return unit
}

func applianceBytes(unit string) float64 {
	switch applianceUnit(unit) {
	case "b", "byte", "bytes":
		return 1
	case "kb", "kib", "kbytes", "kilobytes":
		return 1 << 10
	case "mb", "mib", "mbytes", "megabytes":
		return 1 << 20
	case "gb", "gib", "gbytes", "gigabytes":
		return 1 << 30
	}
	return 0
}

func appliancePercent(unit string) bool {
	switch applianceUnit(unit) {
	case "%", "percent", "percentage":
		return true
	}
	return false
}

// applianceRole interprets one monitoring item by its id and unit, as the C++ Classify does.
func applianceRole(item applianceItem) statRole {
	id := strings.ToLower(item.ID)
	percent, size := appliancePercent(item.Units), applianceBytes(item.Units) > 0
	pick := func(usable bool, kind statKind) statRole {
		if usable {
			return statRole{kind: kind}
		}
		return statRole{}
	}
	pctOr := func(pct, sized statKind) statRole {
		if percent {
			return statRole{kind: pct}
		}
		return pick(size, sized)
	}
	switch id {
	case "cpu.util":
		return pick(percent, statCPU)
	case "mem.total":
		return pick(size, statMemTotal)
	case "mem.usage":
		return pctOr(statMemUtil, statMemUsed)
	case "mem.util":
		return pick(percent, statMemUtil)
	case "swap.total":
		return pick(size, statSwapTotal)
	case "swap.usage":
		return pctOr(statSwapUtil, statSwapUsed)
	case "swap.util":
		return pick(percent, statSwapUtil)
	}
	parts := strings.Split(item.ID, ".")
	switch {
	case strings.HasPrefix(id, "storage.") && len(parts) >= 4 && strings.EqualFold(parts[2], "filesystem"):
		rest := strings.Join(parts[3:], ".")
		role := statRole{key: strings.ToLower(rest), name: item.Instance}
		if role.name == "" {
			role.name = rest
		}
		switch strings.ToLower(parts[1]) {
		case "totalsize":
			role.kind = pick(size, statFsTotal).kind
		case "used":
			role.kind = pick(size, statFsUsed).kind
		case "util":
			role.kind = pick(percent, statFsUtil).kind
		}
		return role
	case strings.HasPrefix(id, "net.") && len(parts) >= 3:
		direction := strings.ToLower(parts[1])
		name := map[string]string{"activity": "bytes", "packetrate": "packets", "error": "errors", "drop": "dropped"}[strings.ToLower(parts[2])]
		iface := item.Instance
		if iface == "" {
			iface = strings.Join(parts[3:], ".")
		}
		if (direction != "rx" && direction != "tx") || name == "" || iface == "" {
			return statRole{}
		}
		return statRole{kind: statNet, key: iface, netKey: direction + "_" + name}
	}
	return statRole{}
}

func latestSample(data []any) (float64, bool) {
	for i := len(data) - 1; i >= 0; i-- {
		var v float64
		switch x := data[i].(type) {
		case float64:
			v = x
		case string:
			f, err := strconv.ParseFloat(strings.TrimSpace(x), 64)
			if err != nil {
				continue
			}
			v = f
		default:
			continue
		}
		if !math.IsNaN(v) && !math.IsInf(v, 0) {
			return v, true
		}
	}
	return 0, false
}

// applianceStats maps the latest samples onto the appliance record (cpu, memory, swap) and returns
// one record per filesystem with both figures and per interface with a byte rate in KiB/s.
func applianceStats(items []applianceItem, series []applianceSeries, center hostmonitor.Record) []hostmonitor.Record {
	byID := map[string]applianceItem{}
	for _, item := range items {
		if applianceRole(item).usable() {
			byID[item.ID] = item
		}
	}
	memTotal, memUsed, memUtil, swapTotal, swapUsed, swapUtil := -1.0, -1.0, -1.0, -1.0, -1.0, -1.0
	type fs struct{ total, used float64 }
	partitions, names := map[string]*fs{}, map[string]string{}
	nics := map[string]map[string]float64{}
	for _, s := range series {
		item, ok := byID[s.Name]
		if !ok {
			continue
		}
		value, ok := latestSample(s.Data)
		role := applianceRole(item)
		if !ok || value < 0 && role.kind != statNet {
			continue
		}
		bytes := applianceBytes(item.Units)
		switch role.kind {
		case statCPU:
			center.Metrics["cpu_percent"] = gauge(max(0, min(100, value)), "percent")
		case statMemTotal:
			memTotal = value * bytes
		case statMemUsed:
			memUsed = value * bytes
		case statMemUtil:
			memUtil = min(100, value)
		case statSwapTotal:
			swapTotal = value * bytes
		case statSwapUsed:
			swapUsed = value * bytes
		case statSwapUtil:
			swapUtil = min(100, value)
		case statFsTotal, statFsUsed:
			p := partitions[role.key]
			if p == nil {
				p = &fs{-1, -1}
				partitions[role.key], names[role.key] = p, role.name
			}
			if role.kind == statFsTotal {
				p.total = value * bytes
			} else {
				p.used = value * bytes
			}
		case statNet:
			if applianceUnit(item.Units) == "kb_per_sec" && (role.netKey == "rx_bytes" || role.netKey == "tx_bytes") {
				if nics[role.key] == nil {
					nics[role.key] = map[string]float64{}
				}
				nics[role.key][role.netKey] = value
			}
		}
	}
	if memTotal > 0 {
		center.Metrics["memory_total"] = gauge(memTotal, "bytes")
		if memUsed >= 0 {
			used := min(memUsed, memTotal)
			center.Metrics["memory_used"] = gauge(used, "bytes")
			memUtil = 100 * used / memTotal
		}
	}
	if memUtil >= 0 {
		center.Metrics["memory_used_percent"] = gauge(memUtil, "percent")
	}
	if swapTotal > 0 {
		center.Metrics["swap_total"] = gauge(swapTotal, "bytes")
		if swapUsed >= 0 {
			used := min(swapUsed, swapTotal)
			center.Metrics["swap_used"] = gauge(used, "bytes")
			swapUtil = 100 * used / swapTotal
		}
	}
	if swapUtil >= 0 {
		center.Metrics["swap_used_percent"] = gauge(swapUtil, "percent")
	}
	var out []hostmonitor.Record
	for _, key := range slices.Sorted(maps.Keys(partitions)) {
		p := partitions[key]
		if p.total <= 0 || p.used < 0 {
			continue
		}
		used := min(p.used, p.total)
		r := newRecord("vsphere:filesystem:"+key, "appliance_filesystem")
		r.Attributes["mountpoint"] = names[key]
		r.Metrics["total"], r.Metrics["used"], r.Metrics["free"] = gauge(p.total, "bytes"), gauge(used, "bytes"), gauge(p.total-used, "bytes")
		out = append(out, r)
	}
	for _, name := range slices.Sorted(maps.Keys(nics)) {
		r := newRecord("vsphere:nic:"+name, "appliance_nic")
		r.Attributes["name"] = name
		for key, v := range nics[name] {
			r.Metrics[key] = gauge(v, "KiBy/s")
		}
		out = append(out, r)
	}
	return out
}

func usableMac(mac string) bool {
	hw, err := net.ParseMAC(mac)
	if err != nil {
		return false
	}
	for _, b := range hw {
		if b != 0 {
			return true
		}
	}
	return false
}

// applianceMac is the MAC of the interface that carries the monitored address, else the only
// usable MAC; none when that is ambiguous.
func applianceMac(interfaces []applianceInterface, address string) string {
	seen := map[string]bool{}
	for _, nic := range interfaces {
		if !usableMac(nic.Mac) || strings.EqualFold(nic.Name, "lo") {
			continue
		}
		mac := strings.ToLower(nic.Mac)
		if nic.IPv4 != nil && nic.IPv4.Address != "" && nic.IPv4.Address == address {
			return mac
		}
		if nic.IPv6 != nil {
			for _, ip := range nic.IPv6.Addresses {
				if ip.Address != "" && strings.EqualFold(ip.Address, address) {
					return mac
				}
			}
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

// applianceVM is the one VM whose guest address is the appliance's, or whose guest host name is its
// host name, as the C++ collector matches it.
func applianceVM(vms []*hostmonitor.Record, addresses []string, hostname string) *hostmonitor.Record {
	if !hostmonitor.UsableHostname(hostname) {
		hostname = ""
	}
	var byIP, both []*hostmonitor.Record
	var byName []*hostmonitor.Record
	for _, vm := range vms {
		if vm.Attributes["template"] == true {
			continue
		}
		named := hostname != "" && hostmonitor.UsableHostname(attrText(*vm, "guest_hostname")) && sameName(attrText(*vm, "guest_hostname"), hostname)
		if named {
			byName = append(byName, vm)
		}
		ip := attrText(*vm, "guest_ip")
		for _, address := range addresses {
			if ip != "" && net.ParseIP(address) != nil && strings.EqualFold(address, ip) {
				byIP = append(byIP, vm)
				if named {
					both = append(both, vm)
				}
				break
			}
		}
	}
	switch {
	case len(byIP) == 1:
		return byIP[0]
	case len(byIP) > 1:
		if len(both) == 1 {
			return both[0]
		}
	case len(byName) == 1:
		return byName[0]
	}
	return nil
}

//go:embed vsphere_appliance.py
var applianceProbe string

const (
	// applianceDetailInterval is the C++ detailIntervalSeconds default: processes, systemd units and
	// vMon are read over SSH at most this often (or once a poll when polls are further apart).
	applianceDetailInterval = 5 * time.Minute
	applianceProbeOutput    = 4 << 20
	applianceMarker         = "CEBURU_APPLIANCE:"
	// The appliance shell (appliancesh) runs one command line; its "shell" command starts the
	// interpreter, which reads the probe on stdin. A bash login shell takes the Linux delivery.
	applianceShellCommand = "shell /usr/bin/python3 -u -"
	linuxPython           = `for py in python3 /usr/libexec/platform-python; do command -v "$py" >/dev/null 2>&1 && exec "$py" -c "$1"; done; exit 127`
)

type applianceProc struct {
	PID               int     `json:"pid"`
	PPID              int     `json:"ppid"`
	State             string  `json:"state"`
	Name              string  `json:"name"`
	CommandLine       string  `json:"command_line"`
	Account           string  `json:"account"`
	DisplayName       string  `json:"display_name"`
	RunState          string  `json:"run_state"`
	StartType         string  `json:"start_type"`
	Health            string  `json:"health"`
	Restarts          float64 `json:"restarts"`
	CountersAvailable bool    `json:"counters_available"`
	CPUPercent        float64 `json:"cpu_percent"`
	MemoryBytes       float64 `json:"memory_bytes"`
	MemoryPercent     float64 `json:"memory_percent"`
	ThreadCount       float64 `json:"thread_count"`
	ReadBytesPerSec   float64 `json:"read_bytes_per_sec"`
	WriteBytesPerSec  float64 `json:"write_bytes_per_sec"`
}

type applianceOS struct {
	CPUPercent         *float64  `json:"cpu_percent"`
	MemoryTotal        float64   `json:"memory_total"`
	MemoryUsed         float64   `json:"memory_used"`
	SwapTotal          float64   `json:"swap_total"`
	SwapUsed           float64   `json:"swap_used"`
	Uptime             float64   `json:"uptime"`
	Kernel             string    `json:"kernel"`
	LogicalProcessors  float64   `json:"logical_processors"`
	Load               []float64 `json:"load"`
	RestartWindowHours float64   `json:"restart_window_hours"`
	UsagePerCore       []struct {
		CPU   string  `json:"cpu"`
		Usage float64 `json:"usage"`
	} `json:"usage_per_core"`
	CPUModel      string   `json:"cpu_model"`
	FrequencyGHz  float64  `json:"frequency_ghz"`
	MaxFrequency  float64  `json:"max_frequency_ghz"`
	MinFrequency  float64  `json:"min_frequency_ghz"`
	ThreadCount   float64  `json:"thread_count"`
	LoggedInUsers []string `json:"logged_in_users"`
	Filesystems   []struct {
		Device     string  `json:"device"`
		Mountpoint string  `json:"mountpoint"`
		Type       string  `json:"type"`
		Total      float64 `json:"total"`
		Used       float64 `json:"used"`
		Free       float64 `json:"free"`
	} `json:"filesystems"`
	Disks []struct {
		Name                 string  `json:"name"`
		ReadBytesPerSec      float64 `json:"read_bytes_per_sec"`
		WriteBytesPerSec     float64 `json:"write_bytes_per_sec"`
		IOUtilizationPercent float64 `json:"io_utilization_percent"`
		IOPS                 float64 `json:"iops"`
	} `json:"disks"`
	Interfaces []struct {
		Name            string  `json:"name"`
		Mac             string  `json:"mac"`
		IPv4            string  `json:"ipv4"`
		InOctets        float64 `json:"in_octets"`
		OutOctets       float64 `json:"out_octets"`
		InErrors        float64 `json:"in_errors"`
		OutErrors       float64 `json:"out_errors"`
		InKbps          float64 `json:"in_kbps"`
		OutKbps         float64 `json:"out_kbps"`
		InErrorsPerMin  float64 `json:"in_errors_per_min"`
		OutErrorsPerMin float64 `json:"out_errors_per_min"`
	} `json:"interfaces"`
	Processes    []applianceProc          `json:"processes"`
	Units        map[string]applianceProc `json:"units"`
	Vmon         map[string]applianceProc `json:"vmon"`
	VmonComplete bool                     `json:"vmon_complete"`
}

type serviceProcess struct {
	pid     int
	account string
	at      time.Time
}

// applianceSSHState is per vCenter: the delivery that last worked, when the last detail cycle
// ran, and the service PID/account cache the every-cycle REST rows carry between detail runs.
var applianceSSHState = struct {
	sync.Mutex
	delivery   map[string]string
	lastDetail map[string]time.Time
	services   map[string]map[string]serviceProcess
}{delivery: map[string]string{}, lastDetail: map[string]time.Time{}, services: map[string]map[string]serviceProcess{}}

// applianceSSH reads the appliance's own operating system over SSH with the Linux credential
// profiles, as the C++ collector does, and fills only what the appliance API left out. rows is
// the appliance part of the batch (center first); the result adds the SSH-only records.
func (v *vcenterInventory) applianceSSH(ctx context.Context, executor transport.Executor, rows []hostmonitor.Record, interval time.Duration) []hostmonitor.Record {
	detailEvery := max(applianceDetailInterval, interval)
	cacheKey := "addr:" + strings.ToLower(hostmonitor.AddressHost(v.target.Address))
	if v.about.InstanceUuid != "" {
		cacheKey = "uuid:" + strings.ToLower(v.about.InstanceUuid)
	}
	now := time.Now()
	applianceSSHState.Lock()
	last, seen := applianceSSHState.lastDetail[v.target.ID]
	detail := !seen || now.Sub(last) >= detailEvery
	if detail {
		applianceSSHState.lastDetail[v.target.ID] = now
	}
	applianceSSHState.Unlock()
	var services []hostmonitor.Record
	var ids []string
	for _, r := range rows {
		if attrText(r, "kind") == "appliance_service" {
			services = append(services, r)
			ids = append(ids, attrText(r, "name"))
		}
	}
	var guest *applianceOS
	if executor != nil && len(v.target.ApplianceCredentialRefs) > 0 && !strings.Contains(strings.ToLower(v.about.OsType), "win") {
		guest = runApplianceProbe(ctx, executor, v.target, detail, ids)
	}
	var extra []hostmonitor.Record
	fresh := false
	if guest != nil {
		if len(rows) == 0 || attrText(rows[0], "kind") != "appliance" {
			extra = append(extra, newRecord("vsphere:appliance", "appliance"))
			rows = extra
		}
		extra = append(extra, mergeApplianceOS(*guest, rows, services, detail)...)
		fresh = detail && guest.Units != nil
	}
	carryServiceProcess(services, cacheKey, detail, fresh, detailEvery+interval)
	return extra
}

// runApplianceProbe runs the appliance probe for the vCenter target vc: locally when the agent runs on
// the appliance, otherwise over SSH with its appliance credentials.
func runApplianceProbe(ctx context.Context, executor transport.Executor, vc hostmonitor.Target, detail bool, ids []string) *applianceOS {
	request, _ := json.Marshal(map[string]any{"detail": detail, "services": ids})
	literal, _ := json.Marshal(string(request))
	program := "import json\nREQUEST = json.loads(" + string(literal) + ")\n" + applianceProbe
	target := hostmonitor.Target{ID: vc.ID + "#appliance", Address: hostmonitor.AddressHost(vc.Address), OS: "linux", Transport: "ssh",
		CredentialRefs: vc.ApplianceCredentialRefs}
	deliveries := []string{"appliance_shell", "linux_python"}
	applianceSSHState.Lock()
	if applianceSSHState.delivery[vc.ID] == "linux_python" {
		deliveries[0], deliveries[1] = deliveries[1], deliveries[0]
	}
	applianceSSHState.Unlock()
	if vc.Resource != "" { // the agent runs on the appliance
		target = hostmonitor.Target{ID: target.ID, OS: "linux", Transport: "local"}
		deliveries = []string{"linux_python"}
	}
	for _, delivery := range deliveries {
		command := transport.Command{Program: applianceShellCommand, Raw: true, Stdin: []byte(program), SeparateStderr: true}
		if delivery == "linux_python" {
			command = transport.Command{Program: "sh", Args: []string{"-c", linuxPython, "sh", program}, SeparateStderr: true}
		}
		data, err := executor.Run(ctx, target, command, applianceProbeOutput)
		if out, ok := parseApplianceProbe(data); err == nil && ok {
			applianceSSHState.Lock()
			applianceSSHState.delivery[vc.ID] = delivery
			applianceSSHState.Unlock()
			return out
		}
		// Only a shell that cannot run the other delivery's command is worth a second attempt.
		if ctx.Err() != nil || errors.Is(err, transport.ErrCredentials) || errors.Is(err, transport.ErrCredentialBackoff) {
			return nil
		}
	}
	return nil
}

func parseApplianceProbe(data []byte) (*applianceOS, bool) {
	i := bytes.LastIndex(data, []byte(applianceMarker))
	if i < 0 {
		return nil, false
	}
	line, _, _ := bytes.Cut(data[i+len(applianceMarker):], []byte("\n"))
	var out applianceOS
	if json.Unmarshal(line, &out) != nil {
		return nil, false
	}
	return &out, true
}

// mergeApplianceOS merges as the C++ collector does: every figure fills a gap the appliance API left
// and never overrides one it gave.
func mergeApplianceOS(guest applianceOS, rows, services []hostmonitor.Record, detail bool) []hostmonitor.Record {
	center := rows[0]
	has := func(key string) bool { _, ok := center.Metrics[key]; return ok }
	if !has("cpu_percent") && guest.CPUPercent != nil {
		center.Metrics["cpu_percent"] = gauge(*guest.CPUPercent, "percent")
	}
	if !has("memory_total") && guest.MemoryTotal > 0 {
		center.Metrics["memory_total"] = gauge(guest.MemoryTotal, "bytes")
		center.Metrics["memory_used"] = gauge(guest.MemoryUsed, "bytes")
		if center.Metrics["memory_used_percent"].Value <= 0 {
			center.Metrics["memory_used_percent"] = gauge(100*guest.MemoryUsed/guest.MemoryTotal, "percent")
		}
	}
	if !has("swap_total") && guest.SwapTotal > 0 {
		center.Metrics["swap_total"] = gauge(guest.SwapTotal, "bytes")
		center.Metrics["swap_used"] = gauge(guest.SwapUsed, "bytes")
		if center.Metrics["swap_used_percent"].Value <= 0 {
			center.Metrics["swap_used_percent"] = gauge(100*guest.SwapUsed/guest.SwapTotal, "percent")
		}
	}
	if !has("uptime") && guest.Uptime > 0 {
		center.Metrics["uptime"] = gauge(guest.Uptime, "s")
	}
	setAttr(center, "cpu_model", guest.CPUModel)
	for key, v := range map[string]float64{"cpu_cores": guest.LogicalProcessors, "cpu_logical_processors": guest.LogicalProcessors, "cpu_current_frequency_ghz": guest.FrequencyGHz,
		"cpu_max_frequency_ghz": guest.MaxFrequency, "cpu_min_frequency_ghz": guest.MinFrequency, "cpu_thread_count": guest.ThreadCount} {
		if v > 0 {
			center.Metrics[key] = gauge(v, "1")
		}
	}
	if len(guest.UsagePerCore) > 0 {
		cores := make([]any, 0, len(guest.UsagePerCore))
		for _, c := range guest.UsagePerCore {
			cores = append(cores, map[string]any{"cpu": c.CPU, "usage": c.Usage})
		}
		center.Attributes["usage_per_core"] = cores
	}
	if len(guest.Load) == 3 && (guest.Load[0] > 0 || guest.Load[1] > 0 || guest.Load[2] > 0) {
		center.Metrics["load_1"], center.Metrics["load_5"], center.Metrics["load_15"] = gauge(guest.Load[0], "1"), gauge(guest.Load[1], "1"), gauge(guest.Load[2], "1")
	}
	setAttr(center, "kernel_version", guest.Kernel)
	if len(guest.LoggedInUsers) > 0 {
		center.Attributes["logged_in_users"] = guest.LoggedInUsers
	}
	var out []hostmonitor.Record
	if detail && guest.Processes != nil {
		center.Metrics["process_count"] = gauge(float64(len(guest.Processes)), "1")
		for _, p := range guest.Processes {
			r := newRecord("vsphere:appliance:process:"+strconv.Itoa(p.PID), "appliance_process")
			r.Attributes["pid"], r.Attributes["parent_pid"], r.Attributes["name"], r.Attributes["state"] = p.PID, p.PPID, p.Name, p.State
			setAttr(r, "command_line", p.CommandLine)
			r.Metrics["cpu_percent"], r.Metrics["memory_bytes"], r.Metrics["memory_percent"] = gauge(p.CPUPercent, "percent"), gauge(p.MemoryBytes, "bytes"), gauge(p.MemoryPercent, "percent")
			r.Metrics["threads"] = gauge(p.ThreadCount, "1")
			r.Metrics["read_bytes_per_sec"], r.Metrics["write_bytes_per_sec"] = gauge(p.ReadBytesPerSec, "By/s"), gauge(p.WriteBytesPerSec, "By/s")
			out = append(out, r)
		}
	}
	apiDiskIO := has("disk.read") || has("disk.write") || has("disk.read_iops") && has("disk.write_iops")
	for _, d := range guest.Disks {
		r := newRecord("vsphere:appliance:disk:"+d.Name, "appliance_disk")
		r.Attributes["name"] = d.Name
		r.Metrics["io_utilization"] = gauge(d.IOUtilizationPercent, "percent")
		if apiDiskIO {
			r.Attributes["utilization_only"] = true
		} else {
			r.Metrics["read_bytes_per_sec"], r.Metrics["write_bytes_per_sec"], r.Metrics["iops"] = gauge(d.ReadBytesPerSec, "By/s"), gauge(d.WriteBytesPerSec, "By/s"), gauge(d.IOPS, "1/s")
		}
		out = append(out, r)
	}
	restFilesystems, restRates := false, false
	for _, r := range rows {
		switch attrText(r, "kind") {
		case "appliance_filesystem":
			restFilesystems = true
		case "appliance_nic":
			_, rx := r.Metrics["rx_bytes"]
			_, tx := r.Metrics["tx_bytes"]
			restRates = restRates || rx || tx
		}
	}
	if !restFilesystems {
		for _, f := range guest.Filesystems {
			r := newRecord("vsphere:appliance:filesystem:"+f.Mountpoint, "appliance_filesystem")
			r.Attributes["mountpoint"], r.Attributes["device"], r.Attributes["filesystem"] = f.Mountpoint, f.Device, f.Type
			r.Metrics["total"], r.Metrics["used"], r.Metrics["free"] = gauge(f.Total, "bytes"), gauge(f.Used, "bytes"), gauge(f.Free, "bytes")
			out = append(out, r)
		}
	}
	var receivedKbps, sentKbps, inErrorsPerMin, outErrorsPerMin float64
	for _, n := range guest.Interfaces {
		r := newRecord("vsphere:appliance:interface:"+n.Name, "appliance_interface")
		r.Attributes["name"] = n.Name
		setAttr(r, "mac", strings.ToLower(n.Mac))
		setAttr(r, "ipv4", n.IPv4)
		r.Metrics["in_octets"], r.Metrics["out_octets"] = gauge(n.InOctets, "By"), gauge(n.OutOctets, "By")
		r.Metrics["in_errors"], r.Metrics["out_errors"] = gauge(n.InErrors, "1"), gauge(n.OutErrors, "1")
		r.Metrics["in_errors_per_min"], r.Metrics["out_errors_per_min"] = gauge(n.InErrorsPerMin, "1"), gauge(n.OutErrorsPerMin, "1")
		if restRates {
			r.Attributes["counters_only"] = true
		} else {
			r.Metrics["in_kbps"], r.Metrics["out_kbps"] = gauge(n.InKbps, "Kib/s"), gauge(n.OutKbps, "Kib/s")
		}
		receivedKbps, sentKbps = receivedKbps+n.InKbps, sentKbps+n.OutKbps
		inErrorsPerMin, outErrorsPerMin = inErrorsPerMin+n.InErrorsPerMin, outErrorsPerMin+n.OutErrorsPerMin
		out = append(out, r)
	}
	if !restRates && receivedKbps+sentKbps > 0 {
		center.Metrics["throughput_received_kbps"], center.Metrics["throughput_sent_kbps"] = gauge(receivedKbps, "KiBy/s"), gauge(sentKbps, "KiBy/s")
	}
	center.Metrics["errors_per_min_receive"], center.Metrics["errors_per_min_transmit"] = gauge(inErrorsPerMin, "1"), gauge(outErrorsPerMin, "1")
	for _, svc := range services {
		id := attrText(svc, "name")
		vmon, isVmon := guest.Vmon[id]
		unit, isUnit := guest.Units[id]
		switch {
		case isVmon && vmon.PID > 0:
			setServiceProcess(svc, vmon)
		case isUnit && unit.PID > 0:
			setServiceProcess(svc, unit)
		case isVmon && vmon.Account != "":
			svc.Attributes["account"] = vmon.Account
		}
		if guest.VmonComplete && !isVmon && isUnit && guest.RestartWindowHours > 0 {
			svc.Metrics["failure_count"] = gauge(unit.Restarts, "1")
			svc.Metrics["restart_window_hours"] = gauge(guest.RestartWindowHours, "h")
			svc.Metrics["failure_frequency"] = gauge(unit.Restarts*24/guest.RestartWindowHours, "1/d")
		}
		if isUnit {
			setAttr(svc, "display_name", unit.DisplayName)
		}
	}
	return out
}

func setServiceProcess(svc hostmonitor.Record, p applianceProc) {
	svc.Attributes["pid"] = p.PID
	setAttr(svc, "account", p.Account)
	if !p.CountersAvailable {
		return
	}
	svc.Metrics["cpu_percent"], svc.Metrics["memory_bytes"], svc.Metrics["memory_percent"] = gauge(p.CPUPercent, "%"), gauge(p.MemoryBytes, "By"), gauge(p.MemoryPercent, "%")
	svc.Metrics["read_bytes_per_sec"], svc.Metrics["write_bytes_per_sec"] = gauge(p.ReadBytesPerSec, "By/s"), gauge(p.WriteBytesPerSec, "By/s")
}

// carryServiceProcess carries service process info as the C++ collector does: a fresh detail run
// replaces the cache, a detail cycle without one drops it, and in between the cached PID and account are attached to
// the REST rows for ttl; a PID is cleared once its service stops, and services the vCenter no
// longer lists leave the cache.
func carryServiceProcess(services []hostmonitor.Record, key string, detail, fresh bool, ttl time.Duration) {
	now := time.Now()
	applianceSSHState.Lock()
	defer applianceSSHState.Unlock()
	cache := applianceSSHState.services
	for k, entries := range cache {
		live := false
		for _, e := range entries {
			live = live || now.Sub(e.at) <= ttl
		}
		if !live {
			delete(cache, k)
		}
	}
	running := func(svc hostmonitor.Record) bool { return strings.EqualFold(attrText(svc, "state"), "STARTED") }
	pidOf := func(svc hostmonitor.Record) int { pid, _ := svc.Attributes["pid"].(int); return pid }
	if fresh {
		entries := map[string]serviceProcess{}
		for _, svc := range services {
			e := serviceProcess{account: attrText(svc, "account"), at: now}
			if running(svc) {
				e.pid = pidOf(svc)
			}
			if e.pid != 0 || e.account != "" {
				entries[strings.ToLower(attrText(svc, "name"))] = e
			}
		}
		delete(cache, key)
		if len(entries) > 0 {
			cache[key] = entries
		}
		return
	}
	entries, ok := cache[key]
	if !ok {
		return
	}
	if detail {
		delete(cache, key)
		return
	}
	if len(services) == 0 {
		return
	}
	present := map[string]bool{}
	for _, svc := range services {
		id := strings.ToLower(attrText(svc, "name"))
		present[id] = true
		e, ok := entries[id]
		if !ok {
			continue
		}
		if now.Sub(e.at) > ttl {
			delete(entries, id)
			continue
		}
		if !running(svc) {
			e.pid = 0
			entries[id] = e
		}
		if pidOf(svc) == 0 && e.pid != 0 {
			svc.Attributes["pid"] = e.pid
		}
		if attrText(svc, "account") == "" {
			setAttr(svc, "account", e.account)
		}
	}
	for id := range entries {
		if !present[id] {
			delete(entries, id)
		}
	}
	if len(entries) == 0 {
		delete(cache, key)
	}
}

// localAppliance recognises the vCenter Server appliance the agent runs on: Linux with vMon and
// vpxd's configuration, whose local endpoint, when it answers, answers as a vCenter. Its address is
// the name the local HTTPS certificate is issued to (read, never trusted). Once the certificate is
// read the result is kept for the life of the process; until then (the appliance still starting)
// it is provisional and checked again on every call.
var localAppliance = struct {
	sync.Mutex
	goos, vpxd, listener string
	vmon                 []string
	checked, present     bool
	found                *hostmonitor.LocalAppliance
}{goos: runtime.GOOS, vpxd: "/etc/vmware-vpx/vpxd.cfg", listener: "127.0.0.1:443",
	vmon: []string{"/usr/sbin/vmon-cli", "/usr/lib/vmware-vmon/vmon-cli", "/bin/vmon-cli", "/usr/bin/vmon-cli"}}

func init() { hostmonitor.DetectLocalVCenter = detectLocalVCenter }

func detectLocalVCenter() (hostmonitor.LocalAppliance, bool) {
	a := &localAppliance
	a.Lock()
	defer a.Unlock()
	if !a.checked {
		a.checked = true
		a.present = a.goos == "linux" && fileExists(a.vpxd) && slices.ContainsFunc(a.vmon, fileExists)
	}
	if !a.present {
		return hostmonitor.LocalAppliance{}, false
	}
	if a.found != nil {
		return *a.found, true
	}
	about, aboutErr := localAbout(a.listener)
	if aboutErr == nil && (!isVCenter(about) || about.InstanceUuid == "") {
		a.present = false
		return hostmonitor.LocalAppliance{}, false
	}
	found := hostmonitor.LocalAppliance{Names: []string{"localhost"}}
	hostname, _ := os.Hostname()
	addresses, _ := net.InterfaceAddrs()
	var interfaceIPs []string
	for _, address := range addresses {
		if ip, _, err := net.ParseCIDR(address.String()); err == nil {
			interfaceIPs = append(interfaceIPs, ip.String())
		}
	}
	conn, err := tls.DialWithDialer(&net.Dialer{Timeout: 3 * time.Second}, "tcp", a.listener, &tls.Config{InsecureSkipVerify: true})
	if err == nil {
		defer conn.Close()
		if certs := conn.ConnectionState().PeerCertificates; len(certs) > 0 {
			leaf := certs[0]
			candidates := slices.Clone(leaf.DNSNames)
			if leaf.Subject.CommonName != "" {
				candidates = append(candidates, leaf.Subject.CommonName)
			}
			for _, ip := range leaf.IPAddresses {
				candidates = append(candidates, ip.String())
			}
			for _, name := range candidates {
				if found.Endpoint == "" && (hostmonitor.UsableHostname(name) || net.ParseIP(name) != nil && !net.ParseIP(name).IsLoopback()) {
					found.Endpoint = name
				}
			}
			found.Names = append(found.Names, candidates...)
		}
	}
	if found.Endpoint == "" && hostmonitor.UsableHostname(hostname) {
		found.Endpoint = hostname
	}
	for _, ip := range interfaceIPs {
		if parsed := net.ParseIP(ip); found.Endpoint == "" && parsed.To4() != nil && !parsed.IsLoopback() {
			found.Endpoint = ip
		}
	}
	found.Names = append(found.Names, hostname)
	found.Names = append(found.Names, interfaceIPs...)
	for i, name := range found.Names {
		found.Names[i] = strings.ToLower(name)
	}
	slices.Sort(found.Names)
	found.Names = slices.Compact(slices.DeleteFunc(found.Names, func(n string) bool { return n == "" }))
	found.Provisional = err != nil
	if !found.Provisional {
		a.found = &found
	}
	return found, true
}

// localAbout reads the about info of the local vSphere endpoint without signing in.
func localAbout(listener string) (types.AboutInfo, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	c, err := vim25.NewClient(ctx, soap.NewClient(&url.URL{Scheme: "https", Host: listener, Path: "/sdk"}, true))
	if err != nil {
		return types.AboutInfo{}, err
	}
	if c.ServiceContent.About.ApiType == "" {
		return types.AboutInfo{}, errors.New("no about info")
	}
	return c.ServiceContent.About, nil
}

// collectLocalVMon reads the vMon services of the appliance the agent runs on, with the appliance probe
// run locally. Their state, startup type and health come from vmon-cli, and each running one's
// process figures from its main process.
func collectLocalVMon(ctx context.Context, req hostmonitor.Request, executor transport.Executor) (hostmonitor.Result, error) {
	guest := runApplianceProbe(ctx, executor, req.Target, true, nil)
	if guest == nil || len(guest.Vmon) == 0 {
		if err := ctx.Err(); err != nil {
			return hostmonitor.Result{}, err
		}
		return hostmonitor.Result{}, &hostmonitor.CollectionError{Code: "dependency_missing", Message: "The appliance's vMon services could not be read; this needs python3 and vmon-cli."}
	}
	result := hostmonitor.Result{Records: []hostmonitor.Record{}, Partial: !guest.VmonComplete}
	add := appender(req, &result)
	for _, name := range slices.Sorted(maps.Keys(guest.Vmon)) {
		vmon := guest.Vmon[name]
		r := serviceRecord(name, vmon.RunState, vmon.Health, vmon.StartType)
		if vmon.PID > 0 {
			setServiceProcess(r, vmon)
		} else if vmon.Account != "" {
			r.Attributes["account"] = vmon.Account
		}
		if !add(r) {
			break
		}
	}
	return result, nil
}

func fileExists(path string) bool {
	_, err := os.Stat(path)
	return err == nil
}
