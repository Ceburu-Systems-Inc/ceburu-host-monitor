package collectors

import (
	"bufio"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	stdnet "net"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/shirou/gopsutil/v4/cpu"
	"github.com/shirou/gopsutil/v4/disk"
	"github.com/shirou/gopsutil/v4/host"
	"github.com/shirou/gopsutil/v4/load"
	"github.com/shirou/gopsutil/v4/mem"
	"github.com/shirou/gopsutil/v4/net"
	"github.com/shirou/gopsutil/v4/process"

	hostmonitor "github.com/Ceburu-Systems-Inc/ceburu-host-monitor"
)

// Native local collectors: system, storage, network, connections and processes through gopsutil,
// with no child process. Metric names match the remote PowerShell and Python collectors, so a host
// reports the same series whether it is monitored locally or agentless:
//
//	system   uptime, cpu_{user,system,idle,...} (s), cpu_percent, load_{1,5,15} (not Windows),
//	         memory_{total,available,used} (By), memory_used_percent, swap_{total,used} (By), process_count,
//	         cpu_cores, cpu_logical_processors, cpu_handle_count, cpu_thread_count,
//	         cpu_{max,min,current}_frequency_ghz; per core "cpu:<n>": usage_per_core (%)
//	storage  per volume: total, used, free (By), used_percent, inodes_{total,used} (Unix)
//	         per disk "disk:<name>": read_bytes, write_bytes, read_ops, write_ops, io_time (s)
//	network  per interface: sent/received bytes, packets, errors and drops; "tcp": connections per state
//	processes per process: cpu_user, cpu_system (s), resident/virtual memory, threads, read/write bytes

type metrics map[string]hostmonitor.Metric

func (m metrics) gauge(name string, value float64, unit string) {
	m[name] = metric(value, unit, "gauge")
}
func (m metrics) counter(name string, value float64, unit string) {
	m[name] = metric(value, unit, "counter")
}

func metric(value float64, unit, kind string) hostmonitor.Metric {
	return hostmonitor.Metric{Value: value, Unit: unit, Type: kind}
}

func collectNative(ctx context.Context, req hostmonitor.Request) (hostmonitor.Result, error) {
	var records []hostmonitor.Record
	var partial bool
	var err error
	switch req.Group {
	case hostmonitor.System:
		records, partial, err = systemRecords(ctx)
	case hostmonitor.Storage:
		records, partial, err = storageRecords(ctx)
	case hostmonitor.Network:
		records, partial, err = networkRecords(ctx)
	case hostmonitor.Processes:
		records, partial, err = processRecords(ctx)
	default:
		return hostmonitor.Result{}, fmt.Errorf("native collector does not implement %s", req.Group)
	}
	if err == nil {
		err = ctx.Err()
	}
	return hostmonitor.Result{Records: records, Partial: partial}, err
}

// systemRecords returns the "host" record plus one "cpu:<n>" record per logical processor.
// A failed optional reading marks the result partial and leaves its metrics out; nothing is
// reported as zero. Per-core layout matches the C++ agent: attribute "cpu" is the core index
// string and usage_per_core is 0–100% (OTEL maps that to agentless.cpu.usage_per_core at 0–1).
func systemRecords(ctx context.Context) ([]hostmonitor.Record, bool, error) {
	info, err := host.InfoWithContext(ctx)
	if err != nil {
		return nil, false, err
	}
	partial := false
	attrs := map[string]any{"hostname": info.Hostname, "os": info.OS, "platform": info.Platform, "platform_version": info.PlatformVersion,
		"kernel_version": info.KernelVersion, "architecture": info.KernelArch, "host_id": info.HostID}
	m := metrics{}
	m.gauge("uptime", float64(info.Uptime), "s")
	m.gauge("up", 1, "1")
	addHostIdentity(ctx, attrs)
	m.gauge("process_count", float64(info.Procs), "{process}")
	if cpus, err := cpu.InfoWithContext(ctx); err == nil && len(cpus) > 0 {
		attrs["cpu_model"] = strings.TrimSpace(cpus[0].ModelName)
		addCPUFrequencyMetrics(m, cpus)
	}
	if n, err := cpu.CountsWithContext(ctx, true); err == nil {
		attrs["cpu_logical_cores"] = n
		m.gauge("cpu_logical_processors", float64(n), "1")
	}
	if n, err := cpu.CountsWithContext(ctx, false); err == nil && n > 0 {
		m.gauge("cpu_cores", float64(n), "1")
	}
	if v, err := mem.VirtualMemoryWithContext(ctx); err == nil {
		m.gauge("memory_total", float64(v.Total), "By")
		m.gauge("memory_available", float64(v.Available), "By")
		m.gauge("memory_used", float64(v.Used), "By")
		m.gauge("memory_used_percent", v.UsedPercent, "%")
	} else {
		partial = true
	}
	if s, err := mem.SwapMemoryWithContext(ctx); err == nil {
		m.gauge("swap_total", float64(s.Total), "By")
		m.gauge("swap_used", float64(s.Used), "By")
		m.gauge("swap_used_percent", s.UsedPercent, "%")
	} else {
		partial = true
	}
	if times, err := cpu.TimesWithContext(ctx, false); err == nil && len(times) > 0 {
		t := times[0]
		m.counter("cpu_user", t.User, "s")
		m.counter("cpu_system", t.System, "s")
		m.counter("cpu_idle", t.Idle, "s")
		if runtime.GOOS == "linux" {
			m.counter("cpu_iowait", t.Iowait, "s")
			m.counter("cpu_irq", t.Irq, "s")
			m.counter("cpu_softirq", t.Softirq, "s")
			m.counter("cpu_steal", t.Steal, "s")
		}
	} else {
		partial = true
	}
	var coreRecords []hostmonitor.Record
	// One sample window for host total and per-core, matching the C++ shared-window approach.
	if usage, err := cpu.PercentWithContext(ctx, 200*time.Millisecond, true); err == nil && len(usage) > 0 {
		sum := 0.0
		for i, value := range usage {
			sum += value
			core := strconv.Itoa(i)
			coreRecords = append(coreRecords, hostmonitor.Record{
				ID:         "cpu:" + core,
				Attributes: map[string]any{"cpu": core},
				Metrics:    metrics{"usage_per_core": metric(value, "%", "gauge")},
			})
		}
		m.gauge("cpu_percent", sum/float64(len(usage)), "%")
	} else {
		partial = true
	}
	if ok := addSystemCPUDetails(ctx, m); !ok {
		partial = true
	}
	// Windows has no load average; gopsutil would start a background sampler to fake one.
	if runtime.GOOS != "windows" {
		if avg, err := load.AvgWithContext(ctx); err == nil {
			m.gauge("load_1", avg.Load1, "1")
			m.gauge("load_5", avg.Load5, "1")
			m.gauge("load_15", avg.Load15, "1")
		} else {
			partial = true
		}
	}
	records := make([]hostmonitor.Record, 0, 1+len(coreRecords))
	records = append(records, hostmonitor.Record{ID: "host", Attributes: attrs, Metrics: m})
	records = append(records, coreRecords...)
	return records, partial, nil
}

// addCPUFrequencyMetrics emits GHz gauges when gopsutil reports MHz, matching C++ cpuDetails.
func addCPUFrequencyMetrics(m metrics, cpus []cpu.InfoStat) {
	var sum, maxHz, minHz float64
	n := 0
	for _, c := range cpus {
		if c.Mhz <= 0 {
			continue
		}
		sum += c.Mhz
		n++
		if maxHz == 0 || c.Mhz > maxHz {
			maxHz = c.Mhz
		}
		if minHz == 0 || c.Mhz < minHz {
			minHz = c.Mhz
		}
	}
	if n == 0 {
		return
	}
	m.gauge("cpu_current_frequency_ghz", (sum/float64(n))/1000, "GHz")
	m.gauge("cpu_max_frequency_ghz", maxHz/1000, "GHz")
	m.gauge("cpu_min_frequency_ghz", minHz/1000, "GHz")
}

// storageRecords returns one record per mounted volume, then one per physical disk with I/O counters.
func storageRecords(ctx context.Context) ([]hostmonitor.Record, bool, error) {
	partitions, err := disk.PartitionsWithContext(ctx, false)
	if err != nil {
		return nil, false, err
	}
	sort.Slice(partitions, func(i, j int) bool { return partitions[i].Mountpoint < partitions[j].Mountpoint })
	var records []hostmonitor.Record
	partial := false
	for _, p := range partitions {
		r := hostmonitor.Record{ID: p.Device + ":" + p.Mountpoint, Attributes: map[string]any{"device": p.Device, "mountpoint": p.Mountpoint, "filesystem": p.Fstype}, Metrics: metrics{}}
		if u, err := disk.UsageWithContext(ctx, p.Mountpoint); err == nil {
			m := metrics(r.Metrics)
			m.gauge("total", float64(u.Total), "By")
			m.gauge("used", float64(u.Used), "By")
			m.gauge("free", float64(u.Free), "By")
			m.gauge("used_percent", u.UsedPercent, "%")
			if u.InodesTotal > 0 {
				m.gauge("inodes_total", float64(u.InodesTotal), "{inode}")
				m.gauge("inodes_used", float64(u.InodesUsed), "{inode}")
			}
		} else {
			partial = true // e.g. an empty card reader; the volume is still listed
		}
		records = append(records, r)
	}
	counters, err := disk.IOCountersWithContext(ctx)
	if err != nil {
		return records, true, nil
	}
	names := make([]string, 0, len(counters))
	for name := range counters {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		c := counters[name]
		m := metrics{}
		m.counter("read_bytes", float64(c.ReadBytes), "By")
		m.counter("write_bytes", float64(c.WriteBytes), "By")
		m.counter("read_ops", float64(c.ReadCount), "{operation}")
		m.counter("write_ops", float64(c.WriteCount), "{operation}")
		m.counter("io_time", float64(c.IoTime)/1000, "s")
		records = append(records, hostmonitor.Record{ID: "disk:" + name, Attributes: map[string]any{"disk": name, "serial": c.SerialNumber}, Metrics: m})
	}
	return records, partial, nil
}

// networkRecords returns one record per interface, plus "tcp" with connection counts per state.
func networkRecords(ctx context.Context) ([]hostmonitor.Record, bool, error) {
	counters, err := net.IOCountersWithContext(ctx, true)
	if err != nil {
		return nil, false, err
	}
	interfaces, err := net.InterfacesWithContext(ctx)
	partial := err != nil
	byName := map[string]net.InterfaceStat{}
	for _, item := range interfaces {
		byName[item.Name] = item
	}
	sort.Slice(counters, func(i, j int) bool { return counters[i].Name < counters[j].Name })
	var records []hostmonitor.Record
	for _, c := range counters {
		attrs := map[string]any{"interface": c.Name, "scope": "host_interface"}
		if info, ok := byName[c.Name]; ok {
			attrs["mac_address"], attrs["addresses"], attrs["flags"], attrs["mtu"] = info.HardwareAddr, info.Addrs, info.Flags, info.MTU
		}
		m := metrics{}
		m.counter("received_bytes", float64(c.BytesRecv), "By")
		m.counter("sent_bytes", float64(c.BytesSent), "By")
		m.counter("received_packets", float64(c.PacketsRecv), "{packet}")
		m.counter("sent_packets", float64(c.PacketsSent), "{packet}")
		m.counter("receive_errors", float64(c.Errin), "{error}")
		m.counter("send_errors", float64(c.Errout), "{error}")
		m.counter("receive_drops", float64(c.Dropin), "{packet}")
		m.counter("send_drops", float64(c.Dropout), "{packet}")
		records = append(records, hostmonitor.Record{ID: c.Name, Attributes: attrs, Metrics: m})
	}
	if states, err := tcpStates(ctx); err == nil {
		m := metrics{}
		for state, n := range states {
			m.gauge("tcp_"+strings.ToLower(state), float64(n), "{connection}")
		}
		records = append(records, hostmonitor.Record{ID: "tcp", Attributes: map[string]any{"scope": "host_tcp"}, Metrics: m})
	} else {
		partial = true
	}
	return records, partial, nil
}

// tcpStates counts TCP sockets per state. Linux reads /proc/net/tcp{,6} directly, because gopsutil
// also walks every process's file descriptors to find owners, which this count does not need.
func tcpStates(ctx context.Context) (map[string]int, error) {
	counts := map[string]int{}
	if runtime.GOOS != "linux" {
		connections, err := net.ConnectionsWithContext(ctx, "tcp")
		for _, c := range connections {
			counts[c.Status]++
		}
		return counts, err
	}
	names := map[string]string{"01": "ESTABLISHED", "02": "SYN_SENT", "03": "SYN_RECV", "04": "FIN_WAIT1", "05": "FIN_WAIT2", "06": "TIME_WAIT",
		"07": "CLOSE", "08": "CLOSE_WAIT", "09": "LAST_ACK", "0A": "LISTEN", "0B": "CLOSING"}
	for _, path := range []string{"/proc/net/tcp", "/proc/net/tcp6"} {
		f, err := os.Open(path)
		if err != nil {
			continue // no IPv6
		}
		lines := bufio.NewScanner(f)
		for lines.Scan() {
			if fields := strings.Fields(lines.Text()); len(fields) > 3 && names[fields[3]] != "" {
				counts[names[fields[3]]]++
			}
		}
		f.Close()
	}
	return counts, nil
}

// processRecords returns one record per process, keyed by PID and start time so a reused PID is a
// new process. Access-denied readings (other users' processes without admin) mark the result partial.
func processRecords(ctx context.Context) ([]hostmonitor.Record, bool, error) {
	pids, err := process.PidsWithContext(ctx)
	if err != nil {
		return nil, false, err
	}
	sort.Slice(pids, func(i, j int) bool { return pids[i] < pids[j] })
	snapshot := processSnapshot() // Windows: parents and thread counts in one call
	hung := hungProcesses()
	var records []hostmonitor.Record
	for _, pid := range pids {
		if err := ctx.Err(); err != nil {
			return records, false, err
		}
		p, err := process.NewProcessWithContext(ctx, pid)
		if err != nil {
			continue // the process exited or is not readable
		}
		created, err := p.CreateTimeWithContext(ctx)
		if err != nil || created <= 0 {
			continue
		}
		attrs := map[string]any{"pid": pid, "created_unix_ms": created}
		m := metrics{}
		if exe, err := p.ExeWithContext(ctx); err == nil && exe != "" {
			attrs["name"], attrs["executable"] = filepath.Base(exe), exe
		} else if name, err := p.NameWithContext(ctx); err == nil {
			attrs["name"] = name
		}
		if line, err := p.CmdlineWithContext(ctx); err == nil {
			if line = boundedCommandLine(line); line != "" {
				attrs["command_line"] = line
			}
		}
		if s, ok := snapshot[pid]; ok {
			attrs["parent_pid"] = s.parent
			attrs["state"] = map[bool]string{false: "running", true: "not_responding"}[hung[pid]]
			m.gauge("threads", float64(s.threads), "{thread}")
		} else {
			if runtime.GOOS == "linux" {
				if st, err := p.StatusWithContext(ctx); err == nil && len(st) > 0 {
					attrs["state"] = linuxProcessState(st[0])
				}
			}
			if parent, err := p.PpidWithContext(ctx); err == nil {
				attrs["parent_pid"] = parent
			}
			if n, err := p.NumThreadsWithContext(ctx); err == nil {
				m.gauge("threads", float64(n), "{thread}")
			}
		}
		if t, err := p.TimesWithContext(ctx); err == nil {
			m.counter("cpu_user", t.User, "s")
			m.counter("cpu_system", t.System, "s")
		}
		if mi, err := p.MemoryInfoWithContext(ctx); err == nil {
			m.gauge("resident_memory", float64(mi.RSS), "By")
			m.gauge("virtual_memory", float64(mi.VMS), "By")
		}
		if io, err := p.IOCountersWithContext(ctx); err == nil {
			m.counter("read_bytes", float64(io.ReadBytes), "By")
			m.counter("write_bytes", float64(io.WriteBytes), "By")
			m.counter("read_operations", float64(io.ReadCount), "{operation}")
			m.counter("write_operations", float64(io.WriteCount), "{operation}")
		}
		records = append(records, hostmonitor.Record{ID: strconv.Itoa(int(pid)) + ":" + strconv.FormatInt(created, 10), Attributes: attrs, Metrics: m})
	}
	return records, false, nil
}

const maxFileRead int64 = 16 << 20

func collectFiles(ctx context.Context, req hostmonitor.Request) (hostmonitor.Result, error) {
	if len(req.Target.Options.Files) == 0 {
		return hostmonitor.Result{}, errors.New("files requires an explicit path allowlist")
	}
	result := hostmonitor.Result{}
	for _, path := range req.Target.Options.Files {
		if err := ctx.Err(); err != nil {
			return result, err
		}
		if req.MaxRecords > 0 && len(result.Records) >= req.MaxRecords {
			result.Partial = true
			break
		}
		path = filepath.Clean(path)
		record := hostmonitor.Record{ID: path, Attributes: map[string]any{"path": path, "exists": true}}
		info, err := os.Lstat(path)
		if os.IsNotExist(err) {
			record.Attributes["exists"] = false
		} else if err != nil {
			record.Attributes["error"] = err.Error()
			result.Partial = true
		} else {
			record.Attributes["size_bytes"] = info.Size()
			record.Attributes["mode"] = info.Mode().String()
			record.Attributes["modified_at"] = info.ModTime().UTC().Format(time.RFC3339Nano)
			if !info.Mode().IsRegular() {
				record.Attributes["hash_status"] = "not_regular"
				result.Partial = true
			} else if info.Size() > maxFileRead {
				record.Attributes["hash_status"] = "read_limit"
				result.Partial = true
			} else {
				f, openErr := os.Open(path)
				if openErr != nil {
					record.Attributes["error"] = openErr.Error()
					result.Partial = true
				} else {
					h := sha256.New()
					read, readErr := copyContext(ctx, h, io.LimitReader(f, maxFileRead+1))
					after, statErr := f.Stat()
					f.Close()
					if readErr != nil || statErr != nil || read > maxFileRead || !os.SameFile(info, after) || after.Size() != info.Size() || !after.ModTime().Equal(info.ModTime()) {
						record.Attributes["hash_status"] = "read_failed_or_changed"
						result.Partial = true
					} else {
						record.Attributes["sha256"] = hex.EncodeToString(h.Sum(nil))
					}
				}
			}
		}
		result.Records = append(result.Records, record)
	}
	return result, ctx.Err()
}

func copyContext(ctx context.Context, w io.Writer, r io.Reader) (int64, error) {
	var total int64
	buffer := make([]byte, 32<<10)
	for {
		if err := ctx.Err(); err != nil {
			return total, err
		}
		n, err := r.Read(buffer)
		if n > 0 {
			written, e := w.Write(buffer[:n])
			total += int64(written)
			if e != nil {
				return total, e
			}
		}
		if err == io.EOF {
			return total, nil
		}
		if err != nil {
			return total, err
		}
	}
}

const maxCommandLine = 1024

func boundedCommandLine(line string) string {
	line = strings.TrimSpace(line)
	if r := []rune(line); len(r) > maxCommandLine {
		line = string(r[:maxCommandLine])
	}
	return line
}

// linuxProcessState turns gopsutil's one-letter /proc state into a word.
func linuxProcessState(code string) string {
	switch code {
	case "R":
		return "running"
	case "S", "I":
		return "sleeping"
	case "D":
		return "disk_sleep"
	case "T", "t":
		return "stopped"
	case "Z":
		return "zombie"
	}
	return strings.ToLower(code)
}

// addHostIdentity adds fqdn, logged-in users and DMI hardware identity where the host exposes them.
func addHostIdentity(ctx context.Context, attrs map[string]any) {
	if name, err := os.Hostname(); err == nil {
		if full, err := stdnet.LookupCNAME(name); err == nil && full != "" {
			attrs["fqdn"] = strings.TrimSuffix(full, ".")
		}
	}
	if users, err := host.UsersWithContext(ctx); err == nil {
		seen := map[string]bool{}
		list := []string{}
		for _, u := range users {
			if u.User != "" && !seen[u.User] {
				seen[u.User] = true
				list = append(list, u.User)
			}
		}
		attrs["logged_in_users"] = list
	}
	if runtime.GOOS == "linux" {
		for key, path := range map[string]string{"manufacturer": "sys_vendor", "model": "product_name", "serial": "product_serial"} {
			if b, err := os.ReadFile("/sys/class/dmi/id/" + path); err == nil {
				if v := strings.TrimSpace(string(b)); v != "" {
					attrs[key] = v
				}
			}
		}
	}
}
