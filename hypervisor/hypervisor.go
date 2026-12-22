// Package hypervisor collects read-only host, VM, and datastore telemetry.
package hypervisor

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	_ "embed"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"net"
	"net/http"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode/utf16"

	"github.com/vmware/govmomi"
	"github.com/vmware/govmomi/session"
	"github.com/vmware/govmomi/view"
	"github.com/vmware/govmomi/vim25"
	"github.com/vmware/govmomi/vim25/methods"
	"github.com/vmware/govmomi/vim25/soap"
	"github.com/vmware/govmomi/vim25/types"

	hostmonitor "github.com/Ceburu-Systems-Inc/ceburu-host-monitor"
	"github.com/Ceburu-Systems-Inc/ceburu-host-monitor/transport"
)

//go:embed hyperv.ps1
var hypervScript string

func Builtin(executor transport.Executor, credentials transport.Credentials) hostmonitor.Collector {
	return hostmonitor.CollectorFunc(func(ctx context.Context, req hostmonitor.Request) (hostmonitor.Result, error) {
		if err := ctx.Err(); err != nil {
			return hostmonitor.Result{}, err
		}
		if req.Group != hostmonitor.Hypervisor {
			return hostmonitor.Result{}, transport.ErrUnsupported
		}
		if req.MaxRecords == 0 {
			req.MaxRecords = 4096
		}
		if req.MaxOutputBytes == 0 {
			req.MaxOutputBytes = 2 << 20
		}
		if req.MaxRecords < 1 || req.MaxRecords > 100000 || req.MaxOutputBytes < 256 || req.MaxOutputBytes > 64<<20 {
			return hostmonitor.Result{}, errors.New("invalid hypervisor collection bounds")
		}
		if req.Target.Transport == "vsphere" {
			if credentials == nil {
				return hostmonitor.Result{}, transport.ErrCredentials
			}
			return collectVSphereTarget(ctx, req, credentials, executor)
		}
		kind := strings.ToLower(req.Target.Options.Hypervisor)
		if kind == "" {
			if req.Target.OS == "windows" {
				kind = "hyperv"
			} else if req.Target.OS == "linux" {
				kind = "libvirt"
			}
		}
		if executor == nil {
			return hostmonitor.Result{}, errors.New("hypervisor command collection requires an executor")
		}
		switch kind {
		case hostmonitor.HypervisorVCenterAppliance:
			if req.Target.Transport != "local" || req.Target.Resource == "" {
				return hostmonitor.Result{}, transport.ErrUnsupported
			}
			return collectLocalVMon(ctx, req, executor)
		case "hyperv":
			if req.Target.OS != "windows" || (req.Target.Transport != "local" && req.Target.Transport != "winrm" && req.Target.Transport != "ssh") {
				return hostmonitor.Result{}, transport.ErrUnsupported
			}
			return collectHyperV(ctx, req, executor)
		case "libvirt":
			if req.Target.OS != "linux" || (req.Target.Transport != "local" && req.Target.Transport != "ssh") {
				return hostmonitor.Result{}, transport.ErrUnsupported
			}
			return collectLibvirt(ctx, req, executor)
		default:
			return hostmonitor.Result{}, transport.ErrUnsupported
		}
	})
}

func collectHyperV(ctx context.Context, req hostmonitor.Request, executor transport.Executor) (hostmonitor.Result, error) {
	units := utf16.Encode([]rune(hypervScript))
	script := make([]byte, len(units)*2)
	for i, u := range units {
		binary.LittleEndian.PutUint16(script[i*2:], u)
	}
	input, _ := json.Marshal(map[string]int{"max_records": req.MaxRecords, "max_bytes": req.MaxOutputBytes})
	command := transport.Command{Program: "powershell.exe", Args: []string{"-NoLogo", "-NoProfile", "-NonInteractive", "-EncodedCommand", base64.StdEncoding.EncodeToString(script)}, Stdin: input}
	command.SeparateStderr = true
	data, err := executor.Run(ctx, req.Target, command, req.MaxOutputBytes)
	if err != nil {
		return hostmonitor.Result{}, err
	}
	if len(data) > req.MaxOutputBytes {
		return hostmonitor.Result{}, transport.ErrOutputLimit
	}
	var result hostmonitor.Result
	if err = json.Unmarshal(data, &result); err != nil {
		return hostmonitor.Result{}, errors.New("invalid Hyper-V collector output")
	}
	if result.Records == nil {
		return hostmonitor.Result{}, errors.New("Hyper-V returned no records array")
	}
	out := hostmonitor.Result{Records: []hostmonitor.Record{}, Partial: result.Partial}
	add := appender(req, &out)
	seen := map[string]bool{}
	for _, row := range result.Records {
		if row.ID == "" || seen[row.ID] {
			return hostmonitor.Result{}, errors.New("Hyper-V returned invalid record identities")
		}
		seen[row.ID] = true
		if !add(row) {
			break
		}
	}
	return out, nil
}

func appender(req hostmonitor.Request, result *hostmonitor.Result) func(hostmonitor.Record) bool {
	used := 64
	return func(row hostmonitor.Record) bool {
		b, err := json.Marshal(row)
		if err != nil || row.ID == "" || len(result.Records) >= req.MaxRecords || used+len(b)+1 > req.MaxOutputBytes {
			result.Partial = true
			return false
		}
		used += len(b) + 1
		result.Records = append(result.Records, row)
		return true
	}
}

func gauge(value float64, unit string) hostmonitor.Metric {
	return hostmonitor.Metric{Value: value, Unit: unit, Type: "gauge"}
}
func providerError(ctx context.Context, operation string) error {
	if ctx.Err() != nil {
		return ctx.Err()
	}
	return fmt.Errorf("vSphere %s failed (verify connectivity, trust, credentials, and read privileges)", operation)
}

func collectLibvirt(ctx context.Context, req hostmonitor.Request, executor transport.Executor) (hostmonitor.Result, error) {
	uri := req.Target.Options.LibvirtURI
	if uri == "" {
		uri = "qemu:///system"
	}
	switch uri {
	case "qemu:///system", "qemu:///session", "xen:///system":
	default:
		return hostmonitor.Result{}, errors.New("libvirt URI must be a local qemu or xen URI; use SSH transport for remote hosts")
	}
	run := func(args ...string) (string, error) {
		data, err := executor.Run(ctx, req.Target, transport.Command{Program: "virsh", Args: append([]string{"-r", "-c", uri}, args...)}, req.MaxOutputBytes)
		if err != nil {
			return "", err
		}
		if len(data) > req.MaxOutputBytes {
			return "", transport.ErrOutputLimit
		}
		return string(data), nil
	}
	result := hostmonitor.Result{Records: []hostmonitor.Record{}}
	add := appender(req, &result)
	info, err := run("nodeinfo")
	if err != nil {
		return result, err
	}
	fields := colonFields(info)
	host := hostmonitor.Record{ID: "libvirt:host", Attributes: map[string]any{"kind": "hypervisor_host", "provider": "libvirt", "cpu.model": fields["CPU model"]}, Metrics: map[string]hostmonitor.Metric{}}
	for _, spec := range []struct {
		field, key, unit string
		scale            float64
	}{{"CPU(s)", "cpu.logical_count", "count", 1}, {"CPU frequency", "cpu.frequency", "hertz", 1e6}, {"Memory size", "memory.total", "bytes", 1024}} {
		if value, ok := leadingNumber(fields[spec.field]); ok {
			host.Metrics[spec.key] = gauge(value*spec.scale, spec.unit)
		}
	}
	if len(host.Metrics) == 0 {
		return result, errors.New("virsh nodeinfo returned no recognized measurements; use C/English command locale")
	}
	if !add(host) {
		return result, nil
	}
	ids, err := run("list", "--all", "--uuid")
	if err != nil {
		return result, err
	}
	for _, id := range strings.Fields(ids) {
		if len(result.Records) >= req.MaxRecords {
			result.Partial = true
			return result, nil
		}
		if !validUUID(id) {
			return result, errors.New("virsh returned invalid VM UUID")
		}
		stats, e := run("domstats", id, "--raw")
		if e != nil {
			return result, e
		}
		row, e := domainStats(id, stats)
		if e != nil {
			return result, e
		}
		if !add(row) {
			return result, nil
		}
	}
	pools, err := run("pool-list", "--all", "--name")
	if err != nil {
		return result, err
	}
	for _, name := range strings.Split(pools, "\n") {
		name = strings.TrimSpace(name)
		if name == "" {
			continue
		}
		if len(result.Records) >= req.MaxRecords {
			result.Partial = true
			break
		}
		info, e := run("pool-info", "--pool", name, "--bytes")
		if e != nil {
			return result, e
		}
		fields = colonFields(info)
		id := fields["UUID"]
		if !validUUID(id) {
			return result, errors.New("virsh returned invalid pool UUID")
		}
		row := hostmonitor.Record{ID: "libvirt:pool:" + id, Attributes: map[string]any{"kind": "storage_pool", "provider": "libvirt", "name": name, "state": fields["State"]}, Metrics: map[string]hostmonitor.Metric{}}
		for _, spec := range []struct{ field, key string }{{"Capacity", "storage.capacity"}, {"Allocation", "storage.allocated"}, {"Available", "storage.free"}} {
			if value, ok := leadingNumber(fields[spec.field]); ok {
				row.Metrics[spec.key] = gauge(value, "bytes")
			}
		}
		if !add(row) {
			return result, nil
		}
	}
	return result, nil
}

func domainStats(id, output string) (hostmonitor.Record, error) {
	row := hostmonitor.Record{ID: "libvirt:vm:" + id, Attributes: map[string]any{"kind": "virtual_machine", "provider": "libvirt"}, Metrics: map[string]hostmonitor.Metric{}}
	for _, line := range strings.Split(output, "\n") {
		line = strings.TrimSpace(line)
		if strings.HasPrefix(line, "Domain: ") {
			row.Attributes["name"] = strings.Trim(strings.TrimPrefix(line, "Domain: "), "'")
			continue
		}
		key, value, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		metric, unit, scale, typ := "", "", float64(1), "gauge"
		switch key {
		case "state.state":
			row.Attributes["state"] = value
			continue
		case "cpu.time":
			metric = "cpu.time"
			unit = "nanoseconds"
			typ = "counter"
		case "balloon.current":
			metric = "memory.assigned"
			unit = "bytes"
			scale = 1024
		case "balloon.maximum":
			metric = "memory.configured"
			unit = "bytes"
			scale = 1024
		case "vcpu.current":
			metric = "cpu.configured_count"
			unit = "count"
		default:
			if strings.HasPrefix(key, "net.") && strings.HasSuffix(key, ".rx.bytes") {
				metric = "network.received"
				unit = "bytes"
				typ = "counter"
			}
			if strings.HasPrefix(key, "net.") && strings.HasSuffix(key, ".tx.bytes") {
				metric = "network.sent"
				unit = "bytes"
				typ = "counter"
			}
			if strings.HasPrefix(key, "block.") && strings.HasSuffix(key, ".rd.bytes") {
				metric = "storage.read"
				unit = "bytes"
				typ = "counter"
			}
			if strings.HasPrefix(key, "block.") && strings.HasSuffix(key, ".wr.bytes") {
				metric = "storage.written"
				unit = "bytes"
				typ = "counter"
			}
		}
		if metric == "" {
			continue
		}
		n, err := strconv.ParseFloat(value, 64)
		if err != nil || n < 0 || math.IsNaN(n) || math.IsInf(n, 0) {
			return row, errors.New("virsh returned an invalid measurement")
		}
		m := row.Metrics[metric]
		m.Value += n * scale
		m.Type = typ
		m.Unit = unit
		row.Metrics[metric] = m
	}
	if len(row.Metrics) == 0 && row.Attributes["state"] == nil {
		return row, errors.New("virsh returned no domain statistics")
	}
	return row, nil
}

func colonFields(output string) map[string]string {
	out := map[string]string{}
	for _, line := range strings.Split(output, "\n") {
		key, value, ok := strings.Cut(line, ":")
		if ok {
			out[strings.TrimSpace(key)] = strings.TrimSpace(value)
		}
	}
	return out
}
func leadingNumber(value string) (float64, bool) {
	fields := strings.Fields(value)
	if len(fields) == 0 {
		return 0, false
	}
	n, err := strconv.ParseFloat(fields[0], 64)
	return n, err == nil && n >= 0 && !math.IsNaN(n) && !math.IsInf(n, 0)
}
func validUUID(s string) bool {
	if len(s) != 36 {
		return false
	}
	for i, c := range s {
		if i == 8 || i == 13 || i == 18 || i == 23 {
			if c != '-' {
				return false
			}
		} else if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f' || c >= 'A' && c <= 'F') {
			return false
		}
	}
	return true
}

// collectVSphere reads a vSphere endpoint's inventory, after admitVSphere lets it sign in.
func collectVSphere(ctx context.Context, req hostmonitor.Request, credential transport.Credential, executor transport.Executor) (hostmonitor.Result, error) {
	result := hostmonitor.Result{Records: []hostmonitor.Record{}}
	endpoint, err := vsphereURL(req.Target)
	if err != nil {
		return result, err
	}
	if credential.Username == "" || credential.Password == "" {
		return result, transport.ErrCredentials
	}
	responseBytes := req.MaxOutputBytes * 2
	if responseBytes < 1<<20 {
		responseBytes = 1 << 20
	}
	if responseBytes > 8<<20 {
		responseBytes = 8 << 20
	}
	key := sessionKey(endpoint, credential, responseBytes, req.Target.VSphereSkipVerify)
	admit := func(about types.AboutInfo) error { return admitVSphere(ctx, req.Target, about) }
	c, created := takeSession(ctx, key)
	if c != nil {
		if err = admit(c.ServiceContent.About); err != nil {
			cleanup, cancel := context.WithTimeout(context.Background(), 3*time.Second)
			endSession(cleanup, c)
			cancel()
			return result, err
		}
	} else {
		if c, err = vsphereLogin(ctx, endpoint, credential, responseBytes, req.Target.VSphereSkipVerify, admit); err != nil {
			return result, err
		}
		created = time.Now()
	}
	healthy := false
	var vc *vcenterInventory
	var inventory *view.ContainerView
	var token string
	collector := c.PropertyCollector().Reference()
	defer func() {
		cleanup, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		if token != "" {
			_, _ = methods.CancelRetrievePropertiesEx(cleanup, c.Client, &types.CancelRetrievePropertiesEx{This: collector, Token: token})
		}
		if inventory != nil {
			_ = inventory.Destroy(cleanup)
		}
		if healthy && vc != nil {
			putSession(key, c, created)
		} else {
			endSession(cleanup, c)
		}
	}()
	containers := []string{"HostSystem", "VirtualMachine", "Datastore", "Network"}
	hostPaths := append([]string{"summary", "summary.quickStats.overallCpuUsage", "summary.quickStats.overallMemoryUsage", "summary.quickStats.uptime"}, hostConfigPaths...)
	datastorePaths, networkPaths := []string{"summary", "vm"}, []string{"name"}
	if isVCenter(c.ServiceContent.About) {
		names, e := managedHostNames(ctx, c.Client)
		if e != nil {
			return result, providerError(ctx, "host inventory")
		}
		recordOwnership(req.Target.ID, names)
		vc = newVCenterInventory(req.Target, c.ServiceContent.About)
		containers = append(containers, vcenterTypes...)
		hostPaths = append(hostPaths, "parent")
		datastorePaths = append(datastorePaths, "parent", "host")
		networkPaths = append(networkPaths, "parent", "summary.accessible", "host", "vm")
	}
	inventory, err = view.NewManager(c.Client).CreateContainerView(ctx, c.ServiceContent.RootFolder, containers, true)
	if err != nil {
		return result, providerError(ctx, "inventory view")
	}
	object := types.ObjectSpec{Obj: inventory.Reference(), Skip: types.NewBool(true), SelectSet: []types.BaseSelectionSpec{&types.TraversalSpec{Type: "ContainerView", Path: "view"}}}
	props := []types.PropertySpec{{Type: "HostSystem", PathSet: hostPaths}, {Type: "VirtualMachine", PathSet: []string{"summary", "summary.quickStats.overallCpuUsage", "summary.quickStats.overallCpuDemand", "summary.quickStats.guestMemoryUsage", "summary.quickStats.hostMemoryUsage", "summary.quickStats.balloonedMemory", "summary.quickStats.swappedMemory", "summary.quickStats.uptimeSeconds", "guest.toolsVersion", "snapshot"}}, {Type: "Datastore", PathSet: datastorePaths}, {Type: "Network", PathSet: networkPaths}}
	if vc != nil {
		props = append(props, vcenterProps...)
		props[1].PathSet = append(props[1].PathSet, "guest.guestFamily", "guest.net")
	}
	pageSize := req.MaxRecords + 1
	if pageSize > 128 {
		pageSize = 128
	}
	page, err := methods.RetrievePropertiesEx(ctx, c.Client, &types.RetrievePropertiesEx{This: collector, SpecSet: []types.PropertyFilterSpec{{ObjectSet: []types.ObjectSpec{object}, PropSet: props}}, Options: types.RetrieveOptions{MaxObjects: int32(pageSize)}})
	if err != nil {
		return result, providerError(ctx, "property retrieval")
	}
	var rows []*hostmonitor.Record
	plan := perfPlan{samples: 1, nics: map[string]*hostmonitor.Record{}, datastores: map[string]*hostmonitor.Record{}, managed: vc != nil}
	if vc != nil {
		plan.samples = perfSampleCount(req.Interval)
	}
	current := page.Returnval
	for current != nil {
		token = current.Token
		for _, content := range current.Objects {
			if vc != nil && vc.observe(content) {
				continue
			}
			if requiredMissing(content) {
				return hostmonitor.Result{}, providerError(ctx, "property access")
			}
			row, e := vsphereRecord(content)
			if e != nil {
				return hostmonitor.Result{}, e
			}
			primary := &row
			rows = append(rows, primary)
			if vc != nil {
				vc.track(content, primary)
			}
			switch content.Obj.Type {
			case "HostSystem":
				if row.Attributes["connection_state"] == string(types.HostSystemConnectionStateConnected) || vc == nil {
					plan.hosts = append(plan.hosts, perfTarget{content.Obj, primary})
				}
				for _, derived := range hostConfigRecords(content, row) {
					d := derived
					rows = append(rows, &d)
					if d.Attributes["kind"] == "physical_nic" {
						plan.nics[content.Obj.Value+"\x00"+attrText(d, "device")] = &d
						if vc != nil {
							vc.nics = append(vc.nics, &d)
						}
					}
				}
			case "VirtualMachine":
				snapshots, count := snapshotRecords(content, row)
				primary.Metrics["snapshot.count"] = gauge(float64(count), "1")
				for _, s := range snapshots {
					d := s
					rows = append(rows, &d)
				}
				if plan.managed {
					for _, name := range []string{"cpu.demand", "memory.used", "memory.ballooned", "memory.swapped"} {
						delete(primary.Metrics, name)
					}
				}
				if row.Attributes["state"] == string(types.VirtualMachinePowerStatePoweredOn) {
					plan.vms = append(plan.vms, perfTarget{content.Obj, primary})
				}
			case "Datastore":
				if uuid := attrText(row, "uuid"); uuid != "" {
					plan.datastores[uuid] = primary
				}
			}
		}
		if token == "" {
			if vc != nil {
				vc.complete = true
			}
			break
		}
		if len(rows) >= req.MaxRecords {
			result.Partial = true
			break
		}
		next, e := methods.ContinueRetrievePropertiesEx(ctx, c.Client, &types.ContinueRetrievePropertiesEx{This: collector, Token: token})
		if e != nil {
			return hostmonitor.Result{}, providerError(ctx, "property continuation")
		}
		current = &next.Returnval
	}
	if err = queryPerformance(ctx, c.Client, plan); err != nil {
		if ctx.Err() != nil {
			return hostmonitor.Result{}, ctx.Err()
		}
		result.Partial = true
	}
	if vc != nil {
		cursor := readCursor(req.Cursor)
		derived := vc.records()
		derived = append(derived, vc.alarms(ctx, c.Client, &derived[0])...)
		events, now := vc.events(ctx, c.Client, &cursor)
		derived = append(append(derived, events...), vc.tasks(ctx, c.Client, &cursor, now)...)
		var vms []*hostmonitor.Record
		for _, row := range rows {
			if row.Attributes["kind"] == "virtual_machine" {
				vms = append(vms, row)
			}
		}
		appliance := vc.applianceRecords(ctx, c.Client, key, url.UserPassword(credential.Username, credential.Password), vms)
		appliance = append(appliance, vc.applianceSSH(ctx, executor, appliance, req.Interval)...)
		vc.guests(vms, appliance)
		if len(appliance) > 0 && hostmonitor.UsableHostname(attrText(appliance[0], "hostname")) {
			setAttr(derived[0], "hostname", attrText(appliance[0], "hostname"))
		}
		derived = append(derived, appliance...)
		for i := range derived {
			rows = append(rows, &derived[i])
		}
		if result.Cursor, err = json.Marshal(cursor); err != nil {
			return hostmonitor.Result{}, err
		}
	}
	sort.SliceStable(rows, func(i, j int) bool { return recordRank(*rows[i]) < recordRank(*rows[j]) })
	add := appender(req, &result)
	for _, row := range rows {
		if !add(*row) {
			break
		}
	}
	healthy = true
	return result, nil
}

// vsphereLogin opens a SOAP session; collectVSphere keeps it for later polls of the same endpoint.
func vsphereLogin(ctx context.Context, endpoint *url.URL, credential transport.Credential, responseBytes int, skipVerify bool, admit func(types.AboutInfo) error) (*govmomi.Client, error) {
	var err error
	client := soap.NewClient(endpoint, skipVerify)
	client.Timeout = 30 * time.Second
	client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	if credential.TLSCAFile != "" {
		if err = client.SetRootCAs(credential.TLSCAFile); err != nil {
			return nil, transport.ErrCredentials
		}
	}
	if credential.TLSCertFile != "" || credential.TLSKeyFile != "" {
		cert, e := tls.LoadX509KeyPair(credential.TLSCertFile, credential.TLSKeyFile)
		if e != nil {
			return nil, transport.ErrCredentials
		}
		client.SetCertificate(cert)
	}
	// govmomi configures TLS on its concrete http.Transport; wrap it afterward.
	client.Transport = boundedTransport{base: client.Transport, max: int64(responseBytes)}
	vim, err := vim25.NewClient(ctx, client)
	if err != nil {
		client.CloseIdleConnections()
		return nil, providerError(ctx, "connection")
	}
	if err = admit(vim.ServiceContent.About); err != nil {
		client.CloseIdleConnections()
		return nil, err
	}
	c := &govmomi.Client{Client: vim, SessionManager: session.NewManager(vim)}
	if err = c.Login(ctx, url.UserPassword(credential.Username, credential.Password)); err != nil {
		client.CloseIdleConnections()
		if soap.IsSoapFault(err) {
			if _, rejected := soap.ToSoapFault(err).VimFault().(types.InvalidLogin); rejected {
				return nil, transport.ErrCredentials // the next name in the pool may fit
			}
		}
		return nil, providerError(ctx, "login")
	}
	return c, nil
}

// sessionMaxAge bounds how long a kept SOAP session is reused before collectVSphere logs in again.
const sessionMaxAge = 20 * time.Minute

type keptSession struct {
	client  *govmomi.Client
	created time.Time
}

var sessions = struct {
	sync.Mutex
	byKey map[string]keptSession
}{byKey: map[string]keptSession{}}

func sessionKey(endpoint *url.URL, credential transport.Credential, responseBytes int, skipVerify bool) string {
	sum := sha256.Sum256([]byte(strings.Join([]string{endpoint.String(), credential.Username, credential.Password, credential.TLSCAFile, credential.TLSCertFile, credential.TLSKeyFile, strconv.Itoa(responseBytes), strconv.FormatBool(skipVerify)}, "\x00")))
	return hex.EncodeToString(sum[:])
}

// takeSession hands out the kept session for key while it is young and the server still knows it.
func takeSession(ctx context.Context, key string) (*govmomi.Client, time.Time) {
	sessions.Lock()
	kept, ok := sessions.byKey[key]
	delete(sessions.byKey, key)
	sessions.Unlock()
	if !ok {
		return nil, time.Time{}
	}
	if time.Since(kept.created) < sessionMaxAge {
		if user, err := kept.client.SessionManager.UserSession(ctx); err == nil && user != nil {
			return kept.client, kept.created
		}
	}
	cleanup, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	endSession(cleanup, kept.client)
	return nil, time.Time{}
}

func putSession(key string, c *govmomi.Client, created time.Time) {
	sessions.Lock()
	previous, ok := sessions.byKey[key]
	sessions.byKey[key] = keptSession{c, created}
	sessions.Unlock()
	if ok {
		cleanup, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		endSession(cleanup, previous.client)
	}
}

func endSession(ctx context.Context, c *govmomi.Client) {
	_ = c.Logout(ctx)
	c.Client.CloseIdleConnections()
}

// recordRank keeps the records the ESXi pages cannot do without ahead of bulk inventory, so a
// record or byte budget sheds inventory first.
func recordRank(r hostmonitor.Record) int {
	switch r.Attributes["kind"] {
	case "vcenter", "appliance": // the vCenter's own identity leads, ahead of its hosts
		return -1
	case "vcenter_uplinks", "vcenter_events", "vcenter_tasks", "hypervisor_host":
		return 0
	case "cluster", "datastore", "alarm", "failed_task", "appliance_service", "appliance_filesystem", "appliance_nic", "appliance_disk", "appliance_interface":
		return 1
	case "virtual_machine":
		return 2
	case "vm_snapshot", "appliance_process":
		return 3
	}
	return 4
}

func attrText(r hostmonitor.Record, key string) string {
	s, _ := r.Attributes[key].(string)
	return s
}

func firstNonEmpty(values ...string) string {
	for _, v := range values {
		if v != "" {
			return v
		}
	}
	return ""
}

// uuidFromURL takes the volume id off a datastore URL; performance counters key datastores by it.
func uuidFromURL(url string) string {
	url = strings.TrimRight(url, "/")
	if i := strings.LastIndex(url, "/"); i >= 0 {
		return url[i+1:]
	}
	return url
}

func vsphereURL(target hostmonitor.Target) (*url.URL, error) {
	address := target.Address
	if net.ParseIP(address) != nil {
		address = net.JoinHostPort(address, "443")
	}
	if !strings.Contains(address, "://") {
		address = "https://" + address
	}
	u, err := url.Parse(address)
	if err != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" || (u.Path != "" && u.Path != "/" && u.Path != "/sdk") {
		return nil, errors.New("vSphere requires an HTTPS host or /sdk URL without embedded credentials")
	}
	if target.Port > 0 {
		u.Host = net.JoinHostPort(u.Hostname(), strconv.Itoa(target.Port))
	}
	u.Path = "/sdk"
	return u, nil
}

func vsphereRecord(content types.ObjectContent) (hostmonitor.Record, error) {
	row := hostmonitor.Record{ID: "vsphere:" + content.Obj.Type + ":" + content.Obj.Value, Attributes: map[string]any{"provider": "vsphere"}, Metrics: map[string]hostmonitor.Metric{}}
	if content.Obj.Value == "" {
		return row, errors.New("vSphere returned empty object reference")
	}
	for _, property := range content.PropSet {
		if property.Name == "name" {
			row.Attributes["name"] = property.Val
			row.Attributes["kind"] = "virtual_network"
			return row, nil
		}
		if property.Name != "summary" {
			continue
		}
		switch summary := property.Val.(type) {
		case types.HostListSummary:
			row.Attributes["kind"] = "hypervisor_host"
			row.Attributes["name"] = summary.Config.Name
			row.Attributes["status"] = string(summary.OverallStatus)
			if h := summary.Hardware; h != nil {
				row.Metrics["memory.total"] = gauge(float64(h.MemorySize), "bytes")
				row.Metrics["cpu.core_count"] = gauge(float64(h.NumCpuCores), "count")
				row.Metrics["cpu.frequency"] = gauge(float64(h.CpuMhz)*1e6, "hertz")
			}
			row.Attributes["reboot_required"] = summary.RebootRequired
			setAttr(row, "managed_by", summary.ManagementServerIp)
			row.Attributes["standalone"] = summary.ManagementServerIp == ""
			if p := summary.Config.Product; p != nil {
				setAttr(row, "product", p.FullName)
				setAttr(row, "version", p.Version)
				setAttr(row, "build", p.Build)
				setAttr(row, "api_version", p.ApiVersion)
				setAttr(row, "os_type", p.OsType)
				setAttr(row, "license_product", p.LicenseProductName)
				setAttr(row, "license_version", p.LicenseProductVersion)
			}
			if h := summary.Hardware; h != nil {
				setAttr(row, "vendor", h.Vendor)
				setAttr(row, "model", h.Model)
				setAttr(row, "hardware_uuid", h.Uuid)
				setAttr(row, "cpu_model", h.CpuModel)
				row.Metrics["cpu.socket_count"] = gauge(float64(h.NumCpuPkgs), "count")
				row.Metrics["cpu.thread_count"] = gauge(float64(h.NumCpuThreads), "count")
			}
			if r := summary.Runtime; r != nil {
				row.Attributes["connection_state"] = string(r.ConnectionState)
				row.Attributes["power_state"] = string(r.PowerState)
				row.Attributes["maintenance_mode"] = r.InMaintenanceMode
				if r.BootTime != nil {
					row.Attributes["boot_time"] = r.BootTime.UTC().Format(time.RFC3339)
				}
			}
		case types.VirtualMachineSummary:
			row.Attributes["kind"] = "virtual_machine"
			row.Attributes["name"] = summary.Config.Name
			row.Attributes["state"] = string(summary.Runtime.PowerState)
			row.Attributes["uuid"] = summary.Config.Uuid
			setAttr(row, "instance_uuid", summary.Config.InstanceUuid)
			row.Attributes["moref"] = content.Obj.Value
			if summary.Config.Template {
				row.Attributes["template"] = true
			}
			guestOS := summary.Config.GuestFullName
			if g := summary.Guest; g != nil {
				guestOS = firstNonEmpty(g.GuestFullName, guestOS)
				setAttr(row, "guest_ip", g.IpAddress)
				setAttr(row, "guest_hostname", g.HostName)
				setAttr(row, "guest_id", g.GuestId)
				setAttr(row, "tools_status", g.ToolsRunningStatus)
			}
			setAttr(row, "guest_os", guestOS)
			if r := summary.Runtime.Host; r != nil {
				row.Attributes["host"] = r.Value
			}
			if s := summary.Storage; s != nil {
				row.Metrics["storage.committed"] = gauge(float64(s.Committed), "bytes")
				row.Metrics["storage.uncommitted"] = gauge(float64(s.Uncommitted), "bytes")
			}
			if summary.Config.MemorySizeMB > 0 {
				row.Metrics["memory.configured"] = gauge(float64(summary.Config.MemorySizeMB)*(1<<20), "bytes")
			}
			if summary.Config.NumCpu > 0 {
				row.Metrics["cpu.configured_count"] = gauge(float64(summary.Config.NumCpu), "count")
			}

		case types.DatastoreSummary:
			row.Attributes["kind"] = "datastore"
			row.Attributes["name"] = summary.Name
			row.Attributes["storage_type"] = summary.Type
			row.Attributes["accessible"] = summary.Accessible
			if summary.MultipleHostAccess != nil {
				row.Attributes["shared"] = *summary.MultipleHostAccess
			}
			row.Attributes["maintenance_mode"] = firstNonEmpty(summary.MaintenanceMode, "normal")
			setAttr(row, "uuid", uuidFromURL(summary.Url))
			if summary.Accessible {
				row.Metrics["storage.capacity"] = gauge(float64(summary.Capacity), "bytes")
				row.Metrics["storage.free"] = gauge(float64(summary.FreeSpace), "bytes")
				row.Metrics["storage.uncommitted"] = gauge(float64(summary.Uncommitted), "bytes")
			}
			for _, p := range content.PropSet {
				if refs, ok := p.Val.(types.ArrayOfManagedObjectReference); ok && p.Name == "vm" {
					row.Metrics["vm_count"] = gauge(float64(len(refs.ManagedObjectReference)), "count")
				}
			}
		default:
			return row, errors.New("vSphere returned an unsupported summary type")
		}
		for _, stat := range content.PropSet {
			if nics, ok := stat.Val.(types.ArrayOfGuestNicInfo); ok && stat.Name == "guest.net" {
				guestNetwork(row, nics.GuestNicInfo)
				continue
			}
			if text, ok := stat.Val.(string); ok && text != "" {
				switch stat.Name {
				case "guest.toolsVersion":
					row.Attributes["tools_version"] = text
				case "guest.guestFamily":
					row.Attributes["guest_family"] = text
				}
				continue
			}
			value, ok := stat.Val.(int32)
			if !ok || value < 0 {
				continue
			}
			switch stat.Name {
			case "summary.quickStats.overallCpuUsage":
				row.Metrics["cpu.used"] = gauge(float64(value)*1e6, "hertz")
			case "summary.quickStats.overallMemoryUsage", "summary.quickStats.guestMemoryUsage":
				row.Metrics["memory.used"] = gauge(float64(value)*(1<<20), "bytes")
			case "summary.quickStats.overallCpuDemand":
				row.Metrics["cpu.demand"] = gauge(float64(value)*1e6, "hertz")
			case "summary.quickStats.balloonedMemory":
				row.Metrics["memory.ballooned"] = gauge(float64(value)*(1<<20), "bytes")
			case "summary.quickStats.swappedMemory":
				row.Metrics["memory.swapped"] = gauge(float64(value)*(1<<20), "bytes")
			case "summary.quickStats.hostMemoryUsage":
				row.Metrics["memory.host_used"] = gauge(float64(value)*(1<<20), "bytes")
			case "summary.quickStats.uptime", "summary.quickStats.uptimeSeconds":
				row.Metrics["uptime"] = gauge(float64(value), "seconds")
			}
		}
		return row, nil
	}
	return row, errors.New("vSphere returned no requested summary")
}

type boundedTransport struct {
	base http.RoundTripper
	max  int64
}

func (t boundedTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	resp, err := t.base.RoundTrip(req)
	if err != nil {
		return nil, err
	}
	resp.Body = &boundedBody{ReadCloser: resp.Body, left: t.max}
	return resp, nil
}

func (t boundedTransport) CloseIdleConnections() {
	if closer, ok := t.base.(interface{ CloseIdleConnections() }); ok {
		closer.CloseIdleConnections()
	}
}

type boundedBody struct {
	io.ReadCloser
	left int64
}

func (b *boundedBody) Read(p []byte) (int, error) {
	if b.left <= 0 {
		return 0, transport.ErrOutputLimit
	}
	if int64(len(p)) > b.left {
		p = p[:b.left]
	}
	n, err := b.ReadCloser.Read(p)
	b.left -= int64(n)
	return n, err
}
