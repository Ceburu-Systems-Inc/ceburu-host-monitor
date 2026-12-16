// Package snmp provides read-only system, resource, storage and IF-MIB telemetry. It never copies
// communities or security parameters into device attributes or state.
package snmp

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	hostmonitor "github.com/Ceburu-Systems-Inc/ceburu-host-monitor"
	"github.com/Ceburu-Systems-Inc/ceburu-host-monitor/transport"
	"github.com/gosnmp/gosnmp"
	"net"
	"strconv"
	"strings"
	"sync"
	"time"
)

type Collector struct {
	credentials transport.Credentials
	flipped     sync.Map // device|user -> bool: the AES-192/256 scheme that device last accepted
}

func New(c transport.Credentials) *Collector { return &Collector{credentials: c} }

// open connects with a credential. A UDP session has no login, so a wrong community or v3 user only shows
// as no answer; when several credentials compete, or the AES-192/256 scheme is in doubt, it asks for
// sysObjectID to find out, and tries the other scheme once before giving the credential up.
func (c *Collector) open(ctx context.Context, t hostmonitor.Target, secret transport.Credential, probe bool) (*gosnmp.GoSNMP, error) {
	key := t.Address + "|" + secret.Username
	prev, _ := c.flipped.Load(key)
	flip, _ := prev.(bool)
	g, err := c.connect(ctx, t, secret, flip)
	if err != nil {
		return nil, err
	}
	ambiguous := (t.Options.SNMPVersion == "" || t.Options.SNMPVersion == "3") && keyExtensionsDiffer(secret)
	if !probe && !ambiguous {
		return g, nil
	}
	if answers(g) {
		return g, nil
	}
	g.Conn.Close()
	if !ambiguous {
		return nil, transport.ErrCredentials
	}
	if g, err = c.connect(ctx, t, secret, !flip); err != nil {
		return nil, err
	}
	if !answers(g) {
		g.Conn.Close()
		return nil, transport.ErrCredentials
	}
	c.flipped.Store(key, !flip)
	return g, nil
}

func (c *Collector) connect(ctx context.Context, t hostmonitor.Target, secret transport.Credential, flip bool) (*gosnmp.GoSNMP, error) {
	g, err := c.client(ctx, t, secret, flip)
	if err != nil {
		return nil, err
	}
	if err = g.Connect(); err != nil {
		return nil, errors.New("SNMP connection failed")
	}
	return g, nil
}

func answers(g *gosnmp.GoSNMP) bool {
	packet, err := g.Get([]string{".1.3.6.1.2.1.1.2.0"})
	return err == nil && packet != nil && packet.Error == gosnmp.NoError
}

// client builds the SNMP session for one credential.
// flip selects the other AES-192/256 key-extension scheme (see keyExtensionsDiffer).
func (c *Collector) client(ctx context.Context, t hostmonitor.Target, secret transport.Credential, flip bool) (*gosnmp.GoSNMP, error) {
	port := t.Port
	if port == 0 {
		port = 161
	}
	if port < 1 || port > 65535 || t.Address == "" {
		return nil, errors.New("invalid SNMP address/port")
	}
	g := &gosnmp.GoSNMP{Target: t.Address, Port: uint16(port), Transport: "udp", Version: gosnmp.Version3, Context: ctx, Timeout: 2 * time.Second, Retries: 0, MaxOids: 50, MaxRepetitions: 10}
	switch t.Options.SNMPVersion {
	case "", "3":
		flags, usm, err := usmFor(secret, flip)
		if err != nil {
			return nil, err
		}
		g.MsgFlags, g.SecurityModel, g.SecurityParameters = flags, gosnmp.UserSecurityModel, usm
		g.ContextName = t.Options.SNMPContext
	case "2c":
		if secret.SNMPCommunity == "" {
			return nil, transport.ErrCredentialMismatch
		}
		g.Version = gosnmp.Version2c
		g.Community = secret.SNMPCommunity
	default:
		return nil, errors.New("unsupported SNMP version")
	}
	return g, nil
}

func (c *Collector) Collect(ctx context.Context, req hostmonitor.Request) (hostmonitor.Result, error) {
	if req.Group != hostmonitor.System && req.Group != hostmonitor.Storage && req.Group != hostmonitor.Network {
		return hostmonitor.Result{}, errors.New("SNMP supports system, storage and network groups")
	}
	if req.MaxRecords < 1 || req.MaxOutputBytes < len(`{"records":[],"partial":true}`) {
		return hostmonitor.Result{}, errors.New("positive SNMP record and output budgets required")
	}
	if c.credentials == nil {
		return hostmonitor.Result{}, errors.New("SNMP credentials required")
	}
	pool := len(req.Target.CredentialPool()) > 1
	client, e := transport.WithCredentials(ctx, c.credentials, req.Target, func(secret transport.Credential) (*gosnmp.GoSNMP, error) {
		return c.open(ctx, req.Target, secret, pool)
	})
	if e != nil {
		return hostmonitor.Result{}, e
	}
	defer client.Conn.Close()
	stop := context.AfterFunc(ctx, func() { _ = client.Conn.Close() })
	defer stop()
	switch req.Group {
	case hostmonitor.System:
		return collectSystem(ctx, client, req)
	case hostmonitor.Storage:
		return collectStorage(ctx, client, req)
	}
	return collectInterfaces(client, req)
}

func collectSystem(ctx context.Context, client *gosnmp.GoSNMP, req hostmonitor.Request) (hostmonitor.Result, error) {
	names := []string{"description", "object_id", "uptime", "contact", "name", "location", "process_count"}
	oids := []string{}
	for _, i := range []int{1, 2, 3, 4, 5, 6} {
		oids = append(oids, fmt.Sprintf(".1.3.6.1.2.1.1.%d.0", i))
	}
	oids = append(oids, hrSystemProcesses)
	packet, e := client.Get(oids)
	if e != nil || packet.Error != gosnmp.NoError {
		return hostmonitor.Result{}, errors.New("SNMP system read failed")
	}
	r := hostmonitor.Record{ID: "host", Attributes: map[string]any{}, Metrics: map[string]hostmonitor.Metric{}}
	out := hostmonitor.Result{Records: []hostmonitor.Record{}}
	for i, p := range packet.Variables {
		if i >= len(names) {
			break
		}
		if p.Type == gosnmp.NoSuchObject || p.Type == gosnmp.NoSuchInstance {
			out.Partial = out.Partial || names[i] != "process_count"
			continue
		}
		switch names[i] {
		case "uptime":
			if value, ok := number(p); ok {
				r.Metrics["uptime"] = hostmonitor.Metric{Value: value / 100, Unit: "s", Type: "gauge"}
			} else {
				out.Partial = true
			}
		case "process_count":
			if value, ok := number(p); ok && value >= 0 {
				r.Metrics["process_count"] = hostmonitor.Metric{Value: value, Unit: "{process}", Type: "gauge"}
			}
		default:
			r.Attributes[names[i]] = stringValue(p)
		}
	}
	cores, partial := addResources(client, &r)
	out.Partial = out.Partial || partial
	if ctx.Err() != nil {
		return hostmonitor.Result{}, ctx.Err()
	}
	remaining := req.MaxOutputBytes - len(`{"records":[],"partial":true}`)
	accepted, e := appendRecord(&out, r, &remaining)
	for i, load := range cores {
		if e != nil || !accepted {
			break
		}
		core := hostmonitor.Record{ID: "cpu:" + strconv.Itoa(i), Attributes: map[string]any{"cpu": strconv.Itoa(i)}, Metrics: map[string]hostmonitor.Metric{"usage_per_core": {Value: load, Unit: "%", Type: "gauge"}}}
		if len(out.Records) >= req.MaxRecords {
			out.Partial = true
			break
		}
		accepted, e = appendRecord(&out, core, &remaining)
	}
	return out, e
}

// addResources adds CPU, memory, swap, load, device identity and operating system to the host record and
// returns each core's load. Every reading is best effort: a device that answers none of them is still a
// device, and one whose walk fails marks the batch partial.
func addResources(client *gosnmp.GoSNMP, r *hostmonitor.Record) (cores []float64, partial bool) {
	gauge := func(name, unit string, value float64) {
		r.Metrics[name] = hostmonitor.Metric{Value: value, Unit: unit, Type: "gauge"}
	}
	note := func(truncated bool, err error) { partial = partial || truncated || err != nil }

	loads, truncated, err := walkRows(client, hrProcessorCPU)
	note(truncated, err)
	var total float64
	for _, l := range loads {
		if v, ok := number(l.pdu); ok && v >= 0 {
			cores = append(cores, v)
			total += v
		}
	}
	haveCPU := len(cores) > 0
	if haveCPU {
		gauge("cpu_percent", "%", total/float64(len(cores)))
		gauge("cpu_logical_processors", "{cpu}", float64(len(cores)))
		gauge("cpu_cores", "{cpu}", float64(len(cores)))
	}

	storages, rejected, truncatedStorage, err := readStorage(client)
	note(truncatedStorage, err)
	partial = partial || rejected > 0
	var ram, swap storage
	var haveMemory bool
	for _, s := range storages {
		switch s.kind {
		case storageRAM:
			ram.total, ram.used, haveMemory = ram.total+s.total, ram.used+s.used, true
		case storageVirtual:
			swap.total, swap.used = swap.total+s.total, swap.used+s.used
		}
	}
	setMemory := func(prefix string, total, used float64) {
		gauge(prefix+"_total", "By", total)
		gauge(prefix+"_used", "By", used)
		gauge(prefix+"_used_percent", "%", used/total*100)
	}
	if haveMemory && ram.total > 0 {
		setMemory("memory", ram.total, ram.used)
	}
	if swap.total > 0 {
		setMemory("swap", swap.total, swap.used)
	}

	if object, ok := getScalar(client, sysObjectID); ok {
		tier := vendorTier{client: client, p: profileFor(stringValue(object))}
		if !haveCPU {
			if v, ok := tier.cpu(); ok {
				gauge("cpu_percent", "%", v)
			}
		}
		if _, have := r.Metrics["memory_total"]; !have {
			if m, ok := tier.memory(); ok {
				if m.total > 0 {
					setMemory("memory", m.total, m.used)
				} else {
					gauge("memory_used_percent", "%", m.percent)
				}
			}
		}
		for name, v := range tier.loadAverages() {
			gauge(name, "1", v)
		}
		partial = partial || tier.partial
	}

	id, truncated, err := readIdentity(client)
	note(truncated, err)
	for key, value := range map[string]string{"manufacturer": id.manufacturer, "model": id.model, "serial": id.serial, "host_id": id.serial} {
		if value != "" {
			r.Attributes[key] = value
		}
	}
	name, version := osFromDescription(fmt.Sprint(r.Attributes["description"]))
	if id.version != "" {
		version = id.version
	}
	for key, value := range map[string]string{"os_name": name, "os_version": version} {
		if value != "" {
			r.Attributes[key] = value
		}
	}
	return cores, partial
}

func collectStorage(ctx context.Context, client *gosnmp.GoSNMP, req hostmonitor.Request) (hostmonitor.Result, error) {
	out := hostmonitor.Result{Records: []hostmonitor.Record{}}
	storages, rejected, truncated, err := readStorage(client)
	if err != nil {
		return out, errors.New("SNMP storage read failed")
	}
	out.Partial = truncated || rejected > 0
	var volumes []disk
	for _, s := range storages {
		if s.kind == storageFixedDisk {
			volumes = append(volumes, disk{name: s.descr, total: s.total, used: s.used})
		}
	}
	if len(volumes) == 0 {
		if object, ok := getScalar(client, sysObjectID); ok {
			tier := vendorTier{client: client, p: profileFor(stringValue(object))}
			var rejectedVendor int
			volumes, rejectedVendor = tier.disks()
			out.Partial = out.Partial || tier.partial || rejectedVendor > 0
		}
	}
	if ctx.Err() != nil {
		return hostmonitor.Result{}, ctx.Err()
	}
	remaining := req.MaxOutputBytes - len(`{"records":[],"partial":true}`)
	for i, v := range volumes {
		mount := v.name
		if mount == "" {
			mount = "storage" + strconv.Itoa(i+1)
		}
		metrics := map[string]hostmonitor.Metric{
			"total": {Value: v.total, Unit: "By", Type: "gauge"},
			"used":  {Value: v.used, Unit: "By", Type: "gauge"},
			"free":  {Value: v.total - v.used, Unit: "By", Type: "gauge"},
		}
		if len(out.Records) >= req.MaxRecords {
			out.Partial = true
			break
		}
		accepted, e := appendRecord(&out, hostmonitor.Record{ID: "fs:" + strconv.Itoa(i+1), Attributes: map[string]any{"mountpoint": mount}, Metrics: metrics}, &remaining)
		if e != nil || !accepted {
			return out, e
		}
	}
	return out, nil
}

func collectInterfaces(client *gosnmp.GoSNMP, req hostmonitor.Request) (hostmonitor.Result, error) {
	if req.MaxRecords < 1 {
		return hostmonitor.Result{}, errors.New("record limit required")
	}
	out := hostmonitor.Result{Records: []hostmonitor.Record{}}
	remaining := req.MaxOutputBytes - len(`{"records":[],"partial":true}`)
	indices := []string{}
	limitError := errors.New("interface limit")
	e := client.BulkWalk(".1.3.6.1.2.1.2.2.1.1", func(p gosnmp.SnmpPDU) error {
		if len(indices) >= req.MaxRecords {
			out.Partial = true
			return limitError
		}
		index := p.Name[strings.LastIndex(p.Name, ".")+1:]
		if _, e := strconv.ParseUint(index, 10, 32); e != nil {
			return errors.New("invalid interface index")
		}
		indices = append(indices, index)
		return nil
	})
	if e != nil && !errors.Is(e, limitError) {
		return out, errors.New("SNMP interface walk failed")
	}
	ipv4, ipTruncated, ipErr := interfaceAddresses(client)
	out.Partial = out.Partial || ipTruncated || ipErr != nil
	// Read legacy values first so available IF-MIB high-capacity values win.
	columns := []struct{ name, oid, unit string }{
		{"name", ".1.3.6.1.2.1.2.2.1.2", ""},
		{"mac_address", ".1.3.6.1.2.1.2.2.1.6", ""},
		{"operational_status", ".1.3.6.1.2.1.2.2.1.8", ""},
		{"speed", ".1.3.6.1.2.1.2.2.1.5", "bit/s"},
		{"high_speed", ".1.3.6.1.2.1.31.1.1.1.15", "bit/s"},
		{"received_bytes_32", ".1.3.6.1.2.1.2.2.1.10", "By"},
		{"sent_bytes_32", ".1.3.6.1.2.1.2.2.1.16", "By"},
		{"received_bytes", ".1.3.6.1.2.1.31.1.1.1.6", "By"},
		{"sent_bytes", ".1.3.6.1.2.1.31.1.1.1.10", "By"},
		{"receive_errors", ".1.3.6.1.2.1.2.2.1.14", "{error}"},
		{"send_errors", ".1.3.6.1.2.1.2.2.1.20", "{error}"},
		{"receive_drops", ".1.3.6.1.2.1.2.2.1.13", "{packet}"},
		{"send_drops", ".1.3.6.1.2.1.2.2.1.19", "{packet}"},
	}
	for _, index := range indices {
		oids := []string{}
		for _, col := range columns {
			oids = append(oids, col.oid+"."+index)
		}
		packet, e := client.Get(oids)
		if e != nil || packet.Error != gosnmp.NoError {
			return out, errors.New("SNMP interface read failed")
		}
		r := hostmonitor.Record{ID: index, Attributes: map[string]any{"interface_index": index}, Metrics: map[string]hostmonitor.Metric{}}
		if address, ok := ipv4[index]; ok {
			r.Attributes["ipv4"] = address
		}
		for i, p := range packet.Variables {
			if i >= len(columns) {
				break
			}
			col := columns[i]
			if p.Type == gosnmp.NoSuchInstance || p.Type == gosnmp.NoSuchObject {
				if col.name == "speed" || col.name == "high_speed" || strings.HasSuffix(col.name, "_32") {
					continue
				}
				if _, available := r.Metrics[col.name]; available {
					continue
				}
				out.Partial = true
				continue
			}
			if col.unit == "" {
				if col.name == "mac_address" {
					if b, ok := p.Value.([]byte); ok {
						r.Attributes[col.name] = net.HardwareAddr(b).String()
					}
				} else {
					r.Attributes[col.name] = stringValue(p)
				}
			} else if value, ok := number(p); ok {
				name := strings.TrimSuffix(col.name, "_32")
				kind := "counter"
				if col.name == "speed" || col.name == "high_speed" {
					kind = "gauge"
				}
				if col.name == "high_speed" {
					if value <= 0 {
						continue
					}
					name, value = "speed", value*1e6
				}
				r.Metrics[name] = hostmonitor.Metric{Value: value, Unit: col.unit, Type: kind}
			} else {
				out.Partial = true
			}
		}
		if _, available := r.Metrics["speed"]; !available {
			out.Partial = true
		}
		accepted, e := appendRecord(&out, r, &remaining)
		if e != nil || !accepted {
			return out, e
		}
	}
	return out, nil
}

// interfaceAddresses maps ifIndex to its first IPv4 address; ipAdEntIfIndex carries the address in its index.
func interfaceAddresses(client *gosnmp.GoSNMP) (map[string]string, bool, error) {
	rows, truncated, err := walkRows(client, ipAdEntIfIndex)
	addresses := map[string]string{}
	for _, r := range rows {
		ifIndex, ok := number(r.pdu)
		address := net.ParseIP(r.index)
		if !ok || address == nil || address.To4() == nil || address.IsLoopback() {
			continue
		}
		key := strconv.FormatInt(int64(ifIndex), 10)
		if _, exists := addresses[key]; !exists {
			addresses[key] = address.String()
		}
	}
	return addresses, truncated, err
}

func appendRecord(out *hostmonitor.Result, record hostmonitor.Record, remaining *int) (bool, error) {
	data, err := json.Marshal(record)
	if err != nil {
		return false, err
	}
	size := len(data)
	if len(out.Records) > 0 {
		size++
	}
	if size > *remaining {
		out.Partial = true
		return false, nil
	}
	*remaining -= size
	out.Records = append(out.Records, record)
	return true, nil
}

func number(p gosnmp.SnmpPDU) (float64, bool) {
	if p.Type == gosnmp.NoSuchInstance || p.Type == gosnmp.NoSuchObject || p.Type == gosnmp.Null {
		return 0, false
	}
	switch v := p.Value.(type) {
	case uint64:
		return float64(v), true
	case uint32:
		return float64(v), true
	case uint:
		return float64(v), true
	case int:
		return float64(v), true
	case int64:
		return float64(v), true
	}
	return 0, false
}
func stringValue(p gosnmp.SnmpPDU) string {
	if b, ok := p.Value.([]byte); ok {
		return string(b)
	}
	return fmt.Sprint(p.Value)
}
