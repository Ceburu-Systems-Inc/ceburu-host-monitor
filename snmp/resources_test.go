package snmp

import (
	"context"
	"net"
	"sort"
	"strconv"
	"strings"
	"testing"
	"time"

	hostmonitor "github.com/Ceburu-Systems-Inc/ceburu-host-monitor"
	"github.com/Ceburu-Systems-Inc/ceburu-host-monitor/transport"
	"github.com/gosnmp/gosnmp"
)

type mib map[string]gosnmp.SnmpPDU

func (m mib) text(oid, value string) {
	m[oid] = gosnmp.SnmpPDU{Name: oid, Type: gosnmp.OctetString, Value: []byte(value)}
}
func (m mib) integer(oid string, v int) {
	m[oid] = gosnmp.SnmpPDU{Name: oid, Type: gosnmp.Integer, Value: v}
}
func (m mib) gauge(oid string, v uint) {
	m[oid] = gosnmp.SnmpPDU{Name: oid, Type: gosnmp.Gauge32, Value: v}
}
func (m mib) object(oid, v string) {
	m[oid] = gosnmp.SnmpPDU{Name: oid, Type: gosnmp.ObjectIdentifier, Value: v}
}
func (m mib) rows(column string, rows map[string]uint) {
	for index, v := range rows {
		m.gauge(column+"."+index, v)
	}
}

func oidLess(a, b string) bool {
	x, y := strings.Split(strings.TrimPrefix(a, "."), "."), strings.Split(strings.TrimPrefix(b, "."), ".")
	for i := 0; i < len(x) && i < len(y); i++ {
		m, _ := strconv.Atoi(x[i])
		n, _ := strconv.Atoi(y[i])
		if m != n {
			return m < n
		}
	}
	return len(x) < len(y)
}

// serveMIB answers SNMPv2c GET and GETBULK from a fixed MIB on loopback; it never discovers devices.
func serveMIB(t *testing.T, m mib) hostmonitor.Target {
	t.Helper()
	conn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { conn.Close() })
	order := make([]string, 0, len(m))
	for oid := range m {
		order = append(order, oid)
	}
	sort.Slice(order, func(i, j int) bool { return oidLess(order[i], order[j]) })
	go func() {
		decoder := &gosnmp.GoSNMP{Version: gosnmp.Version2c, Community: "fixture"}
		buffer := make([]byte, 65536)
		for {
			n, peer, err := conn.ReadFromUDP(buffer)
			if err != nil {
				return
			}
			packet, err := decoder.SnmpDecodePacket(buffer[:n])
			if err != nil {
				return
			}
			var variables []gosnmp.SnmpPDU
			for _, request := range packet.Variables {
				if packet.PDUType != gosnmp.GetBulkRequest {
					pdu, ok := m[request.Name]
					if !ok {
						pdu = gosnmp.SnmpPDU{Name: request.Name, Type: gosnmp.NoSuchInstance}
					}
					variables = append(variables, pdu)
					continue
				}
				start := sort.Search(len(order), func(i int) bool { return oidLess(request.Name, order[i]) })
				for i := 0; i < int(packet.MaxRepetitions); i++ {
					if start+i >= len(order) {
						variables = append(variables, gosnmp.SnmpPDU{Name: request.Name, Type: gosnmp.EndOfMibView})
						break
					}
					variables = append(variables, m[order[start+i]])
				}
			}
			packet.PDUType, packet.Variables, packet.Error, packet.ErrorIndex = gosnmp.GetResponse, variables, gosnmp.NoError, 0
			data, err := packet.MarshalMsg()
			if err != nil {
				return
			}
			if _, err = conn.WriteToUDP(data, peer); err != nil {
				return
			}
		}
	}()
	return hostmonitor.Target{ID: "mib", Address: "127.0.0.1", Port: conn.LocalAddr().(*net.UDPAddr).Port, OS: "network", Transport: "snmp", CredentialRefs: []string{"fixture"}, Options: hostmonitor.TargetOptions{SNMPVersion: "2c"}}
}

func collectMIB(t *testing.T, m mib, group hostmonitor.Group, maxRecords int) hostmonitor.Result {
	t.Helper()
	collector := New(credentialSource{transport.Credential{SNMPCommunity: "fixture"}})
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	result, err := collector.Collect(ctx, hostmonitor.Request{Target: serveMIB(t, m), Group: group, MaxRecords: maxRecords, MaxOutputBytes: 1 << 20})
	if err != nil {
		t.Fatal(err)
	}
	return result
}

func system(m mib, sysObject, description string) mib {
	m.text(".1.3.6.1.2.1.1.1.0", description)
	m.object(".1.3.6.1.2.1.1.2.0", sysObject)
	m.integer(".1.3.6.1.2.1.1.3.0", 360000)
	m.text(".1.3.6.1.2.1.1.4.0", "noc")
	m.text(".1.3.6.1.2.1.1.5.0", "sw1")
	m.text(".1.3.6.1.2.1.1.6.0", "rack 4")
	return m
}

func metric(t *testing.T, r hostmonitor.Record, name string) float64 {
	t.Helper()
	v, ok := r.Metrics[name]
	if !ok {
		t.Fatalf("%s missing in %v", name, r.Metrics)
	}
	return v.Value
}

func hostResources(m mib) {
	m.rows(".1.3.6.1.2.1.25.3.3.1.2", map[string]uint{"196608": 10, "196609": 30})
	m.gauge(".1.3.6.1.2.1.25.1.6.0", 87)
	for index, s := range map[string]struct {
		kind        int
		descr       string
		units, size int
		used        int
	}{
		"1": {2, "Physical memory", 1024, 1000, 250},
		"2": {3, "Swap space", 1024, 400, 100},
		"3": {4, "/", 4096, 1000, 400},
		"4": {4, "/boot", 1024, 100, 10},
		"5": {5, "Network disk", 1024, 100, 10},
	} {
		m.object(".1.3.6.1.2.1.25.2.3.1.2."+index, ".1.3.6.1.2.1.25.2.1."+strconv.Itoa(s.kind))
		m.text(".1.3.6.1.2.1.25.2.3.1.3."+index, s.descr)
		m.integer(".1.3.6.1.2.1.25.2.3.1.4."+index, s.units)
		m.integer(".1.3.6.1.2.1.25.2.3.1.5."+index, s.size)
		m.integer(".1.3.6.1.2.1.25.2.3.1.6."+index, s.used)
	}
}

func TestSystemHostResourcesAndEntityIdentity(t *testing.T) {
	m := system(mib{}, ".1.3.6.1.4.1.8072.3.2.10", "Linux edge 6.1 #1 SMP\nsecond line")
	hostResources(m)
	m.integer(".1.3.6.1.2.1.47.1.1.1.1.5.1", 11)
	m.integer(".1.3.6.1.2.1.47.1.1.1.1.5.2", 3)
	m.text(".1.3.6.1.2.1.47.1.1.1.1.12.1", "container")
	m.text(".1.3.6.1.2.1.47.1.1.1.1.12.2", " Acme ")
	m.text(".1.3.6.1.2.1.47.1.1.1.1.13.2", "AC-48")
	m.text(".1.3.6.1.2.1.47.1.1.1.1.11.2", "SN123")
	m.text(".1.3.6.1.2.1.47.1.1.1.1.10.2", "9.9.1")
	result := collectMIB(t, m, hostmonitor.System, 10)
	if result.Partial || len(result.Records) != 3 {
		t.Fatalf("partial=%v records=%d", result.Partial, len(result.Records))
	}
	host := result.Records[0]
	want := map[string]float64{"cpu_percent": 20, "cpu_logical_processors": 2, "cpu_cores": 2, "memory_total": 1024000, "memory_used": 256000, "memory_used_percent": 25, "swap_total": 409600, "swap_used": 102400, "swap_used_percent": 25, "process_count": 87, "uptime": 3600}
	for name, value := range want {
		if got := metric(t, host, name); got != value {
			t.Errorf("%s = %v, want %v", name, got, value)
		}
	}
	for key, value := range map[string]string{"manufacturer": "Acme", "model": "AC-48", "serial": "SN123", "host_id": "SN123", "os_version": "9.9.1", "os_name": "Linux edge 6.1 #1 SMP", "name": "sw1"} {
		if host.Attributes[key] != value {
			t.Errorf("%s = %v, want %q", key, host.Attributes[key], value)
		}
	}
	if result.Records[1].ID != "cpu:0" || metric(t, result.Records[1], "usage_per_core") != 10 || metric(t, result.Records[2], "usage_per_core") != 30 {
		t.Fatalf("per-core records: %+v", result.Records[1:])
	}
}

func TestSystemRecordLimitDropsCoresAsPartial(t *testing.T) {
	m := system(mib{}, ".1.3.6.1.4.1.8072.3.2.10", "d")
	hostResources(m)
	result := collectMIB(t, m, hostmonitor.System, 1)
	if len(result.Records) != 1 || !result.Partial {
		t.Fatalf("records=%d partial=%v", len(result.Records), result.Partial)
	}
}

func TestCiscoProfileFillsWhatHostResourcesLacks(t *testing.T) {
	m := system(mib{}, ".1.3.6.1.4.1.9.1.1208", "Cisco IOS Software, C2960 Software, Version 15.0(2)SE, RELEASE SOFTWARE")
	m.rows(".1.3.6.1.4.1.9.9.109.1.1.1.1.8", map[string]uint{"1": 10, "2": 20})
	m.rows(".1.3.6.1.4.1.9.9.48.1.1.1.5", map[string]uint{"1": 600, "2": 100})
	m.rows(".1.3.6.1.4.1.9.9.48.1.1.1.6", map[string]uint{"1": 400, "2": 100})
	m.rows(".1.3.6.1.4.1.9.9.10.1.1.4.1.12", map[string]uint{"1.1": 1000, "2.1": 3000})
	m.rows(".1.3.6.1.4.1.9.9.10.1.1.4.1.13", map[string]uint{"1.1": 400, "2.1": 1000})
	m.text(".1.3.6.1.4.1.9.9.10.1.1.4.1.14.1.1", "flash")
	m.text(".1.3.6.1.4.1.9.9.10.1.1.4.1.14.2.1", "flash2")

	host := collectMIB(t, m, hostmonitor.System, 10).Records[0]
	for name, value := range map[string]float64{"cpu_percent": 15, "memory_total": 1200, "memory_used": 700, "memory_used_percent": 700.0 / 1200 * 100} {
		if got := metric(t, host, name); got != value {
			t.Errorf("%s = %v, want %v", name, got, value)
		}
	}
	if host.Attributes["os_version"] != "15.0(2)SE" {
		t.Errorf("version from sysDescr: %v", host.Attributes["os_version"])
	}
	disks := collectMIB(t, m, hostmonitor.Storage, 10).Records
	if len(disks) != 2 || disks[0].Attributes["mountpoint"] != "flash" || metric(t, disks[0], "used") != 600 || metric(t, disks[1], "total") != 3000 || metric(t, disks[1], "free") != 1000 {
		t.Fatalf("flash partitions: %+v", disks)
	}
}

func TestHostResourcesWinOverVendorProfile(t *testing.T) {
	m := system(mib{}, ".1.3.6.1.4.1.9.1.1", "d")
	hostResources(m)
	m.rows(".1.3.6.1.4.1.9.9.109.1.1.1.1.8", map[string]uint{"1": 99})
	if got := metric(t, collectMIB(t, m, hostmonitor.System, 10).Records[0], "cpu_percent"); got != 20 {
		t.Fatalf("vendor CPU replaced the HOST-RESOURCES reading: %v", got)
	}
}

func TestJuniperMemoryUsesRoutingEngineRow(t *testing.T) {
	m := system(mib{}, ".1.3.6.1.4.1.2636.1.1.1.2.21", "d")
	m.text(".1.3.6.1.4.1.2636.3.1.13.1.5.1.1.0.0", "midplane")
	m.text(".1.3.6.1.4.1.2636.3.1.13.1.5.9.1.0.0", "Routing Engine 0")
	m.rows(".1.3.6.1.4.1.2636.3.1.13.1.11", map[string]uint{"1.1.0.0": 0, "9.1.0.0": 40})
	m.rows(".1.3.6.1.4.1.2636.3.1.13.1.15", map[string]uint{"1.1.0.0": 0, "9.1.0.0": 2048})
	host := collectMIB(t, m, hostmonitor.System, 10).Records[0]
	if metric(t, host, "memory_total") != 2048*1024*1024 || metric(t, host, "memory_used") != 2048*1024*1024*40/100 {
		t.Fatalf("juniper memory: %v", host.Metrics)
	}
}

func TestFortinetPercentOnlyMemoryAndKilobyteDisk(t *testing.T) {
	m := system(mib{}, ".1.3.6.1.4.1.12356.101.1.1", "d")
	m.gauge(".1.3.6.1.4.1.12356.101.4.1.3.0", 33)
	m.gauge(".1.3.6.1.4.1.12356.101.4.1.4.0", 44)
	m.gauge(".1.3.6.1.4.1.12356.101.4.1.5.0", 2000)
	m.gauge(".1.3.6.1.4.1.12356.101.4.1.6.0", 500)
	host := collectMIB(t, m, hostmonitor.System, 10).Records[0]
	if metric(t, host, "cpu_percent") != 33 || metric(t, host, "memory_used_percent") != 44 {
		t.Fatalf("fortinet: %v", host.Metrics)
	}
	if _, ok := host.Metrics["memory_total"]; ok {
		t.Fatal("percent-only platform must not invent installed RAM")
	}
	disk := collectMIB(t, m, hostmonitor.Storage, 10).Records
	if len(disk) != 1 || metric(t, disk[0], "total") != 2000*1024 || metric(t, disk[0], "used") != 500*1024 {
		t.Fatalf("fortinet disk: %+v", disk)
	}
}

func TestUCDCatchAllReadsMemoryLoadAndDisks(t *testing.T) {
	m := system(mib{}, ".1.3.6.1.4.1.99999.1", "d")
	m.integer(".1.3.6.1.4.1.2021.4.5.0", 1000)
	m.integer(".1.3.6.1.4.1.2021.4.6.0", 600)
	for i, load := range []string{"0.15", "0.25", "0.35"} {
		m.text(".1.3.6.1.4.1.2021.10.1.3."+strconv.Itoa(i+1), load)
	}
	m.text(".1.3.6.1.4.1.2021.9.1.2.1", "/data")
	m.integer(".1.3.6.1.4.1.2021.9.1.6.1", 1000)
	m.integer(".1.3.6.1.4.1.2021.9.1.8.1", 250)
	host := collectMIB(t, m, hostmonitor.System, 10).Records[0]
	for name, value := range map[string]float64{"memory_total": 1000 * 1024, "memory_used": 400 * 1024, "load_1": 0.15, "load_5": 0.25, "load_15": 0.35} {
		if got := metric(t, host, name); got != value {
			t.Errorf("%s = %v, want %v", name, got, value)
		}
	}
	disk := collectMIB(t, m, hostmonitor.Storage, 10).Records
	if len(disk) != 1 || disk[0].Attributes["mountpoint"] != "/data" || metric(t, disk[0], "used") != 250*1024 {
		t.Fatalf("ucd disk: %+v", disk)
	}
}

func TestStorageRejectsImpossibleRows(t *testing.T) {
	m := system(mib{}, ".1.3.6.1.4.1.8072.3.2.10", "d")
	hostResources(m)
	m.integer(".1.3.6.1.2.1.25.2.3.1.6.4", 500)
	m.integer(".1.3.6.1.2.1.25.2.3.1.5.3", 1000)
	m.integer(".1.3.6.1.2.1.25.2.3.1.6.3", -1)
	result := collectMIB(t, m, hostmonitor.Storage, 10)
	if !result.Partial || len(result.Records) != 0 {
		t.Fatalf("rows with a negative used or used above size must be dropped and flagged: %+v", result)
	}
}

func TestStorageGroupListsFixedDisksOnly(t *testing.T) {
	m := system(mib{}, ".1.3.6.1.4.1.8072.3.2.10", "d")
	hostResources(m)
	result := collectMIB(t, m, hostmonitor.Storage, 10)
	if result.Partial || len(result.Records) != 2 {
		t.Fatalf("partial=%v %+v", result.Partial, result.Records)
	}
	root := result.Records[0]
	if root.Attributes["mountpoint"] != "/" || metric(t, root, "total") != 4096000 || metric(t, root, "used") != 1638400 || metric(t, root, "free") != 2457600 {
		t.Fatalf("root volume: %+v", root)
	}
}

func TestInterfaceCarriesIPv4FromAddressTable(t *testing.T) {
	m := mib{}
	m.integer(".1.3.6.1.2.1.2.2.1.1.1", 1)
	m.integer(".1.3.6.1.2.1.2.2.1.1.7", 7)
	m.text(".1.3.6.1.2.1.2.2.1.2.7", "Gi0/7")
	m.gauge(".1.3.6.1.2.1.31.1.1.1.15.7", 1000)
	m.integer(".1.3.6.1.2.1.4.20.1.2.127.0.0.1", 1)
	m.integer(".1.3.6.1.2.1.4.20.1.2.10.1.2.3", 7)
	m.integer(".1.3.6.1.2.1.4.20.1.2.10.9.9.9", 7)
	result := collectMIB(t, m, hostmonitor.Network, 10)
	if len(result.Records) != 2 || result.Records[1].Attributes["ipv4"] != "10.1.2.3" {
		t.Fatalf("interfaces: %+v", result.Records)
	}
	if _, loopback := result.Records[0].Attributes["ipv4"]; loopback {
		t.Fatal("loopback address reported")
	}
}

func TestProfileMatchingAndParsing(t *testing.T) {
	for oid, want := range map[string]string{".1.3.6.1.4.1.9.1.1": "cisco", "1.3.6.1.4.1.9.1.1": "cisco", "1.3.6.1.4.1.2636.1": "juniper", "1.3.6.1.4.1.12356.1": "fortinet", "1.3.6.1.4.1.11.2.3": "hpe", "1.3.6.1.4.1.90.1": "ucd", "1.3.6.1.4.1.99.1": "ucd"} {
		if got := profileFor(oid).name; got != want {
			t.Errorf("%s -> %s, want %s", oid, got, want)
		}
	}
	if bytesOf(-5, kilobytes) != 0 || bytesOf(2, megabytes) != 2*1024*1024 || bytesOf(3, count) != 3 {
		t.Fatal("byte scaling")
	}
	name, version := osFromDescription("RouterOS CRS309\nrest")
	if name != "RouterOS CRS309" || version != "" {
		t.Fatalf("%q %q", name, version)
	}
	if _, version = osFromDescription("JUNOS Version 21.4R3-S2, built"); version != "21.4R3-S2" {
		t.Fatalf("%q", version)
	}
	if got := fold([]row{{pdu: gosnmp.SnmpPDU{Type: gosnmp.Gauge32, Value: uint(10)}}, {pdu: gosnmp.SnmpPDU{Type: gosnmp.Gauge32, Value: uint(30)}}}, average); got != 20 {
		t.Fatalf("average %v", got)
	}
}
