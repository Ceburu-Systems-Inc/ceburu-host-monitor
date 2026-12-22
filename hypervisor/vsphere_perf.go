package hypervisor

import (
	"cmp"
	"context"
	"errors"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/vmware/govmomi/performance"
	"github.com/vmware/govmomi/vim25"
	"github.com/vmware/govmomi/vim25/types"

	hostmonitor "github.com/Ceburu-Systems-Inc/ceburu-host-monitor"
)

const (
	perfIntervalSeconds = 20 // the real-time sample period of ESXi and vCenter
	perfTimeout         = 10 * time.Second
	perfBatch           = 50
	maxPerfVMs          = 500 // the backend reads at most 500 VMs per host
	hostPerfBatch       = 64
)

// perfSpec maps one counter to a record metric. instance "" is the aggregate series; "*" asks for
// every instance (vmnic, datastore uuid) and the series' own instance names the target.
type perfSpec struct {
	counter, instance, metric, unit string
	scale                           float64
}

var vmPerf = []perfSpec{
	{"cpu.usage.average", "", "cpu.usage", "%", 0.01},
	{"cpu.ready.summation", "", "cpu.ready", "ms", 1},
	{"net.received.average", "", "net.received", "KiBy/s", 1},
	{"net.transmitted.average", "", "net.transmitted", "KiBy/s", 1},
	{"disk.maxTotalLatency.latest", "", "disk.latency_max", "ms", 1},
	{"cpu.costop.summation", "", "cpu.costop", "ms", 1},
	{"mem.consumed.average", "", "memory.consumed", "By", 1024},
	{"mem.shared.average", "", "memory.shared", "By", 1024},
	{"virtualDisk.read.average", "*", "disk.read", "KiBy/s", 1},
	{"virtualDisk.write.average", "*", "disk.write", "KiBy/s", 1},
	{"virtualDisk.numberReadAveraged.average", "*", "disk.read_iops", "1/s", 1},
	{"virtualDisk.numberWriteAveraged.average", "*", "disk.write_iops", "1/s", 1},
	{"net.droppedRx.summation", "", "net.dropped_rx", "{packet}", 1},
	{"net.droppedTx.summation", "", "net.dropped_tx", "{packet}", 1},
}

// managedVMPerf is vmPerf for a VM a vCenter reports. The C++ vCenter collector takes its demand and
// its active, ballooned and swapped memory from these counters over the window, not quick stats.
var managedVMPerf = append(slices.Clone(vmPerf),
	perfSpec{"cpu.demand.average", "", "cpu.demand", "hertz", 1e6},
	perfSpec{"mem.active.average", "", "memory.used", "bytes", 1024},
	perfSpec{"mem.vmmemctl.average", "", "memory.ballooned", "bytes", 1024},
	perfSpec{"mem.swapped.average", "", "memory.swapped", "bytes", 1024},
)

// hostPerf is the C++ collector's host counter set. Percent counters arrive in hundredths of a
// percent and become ratios; kilobyte counters become bytes.
var hostPerf = []perfSpec{
	{"cpu.ready.summation", "", "perf.cpu.ready", "ms", 1},
	{"cpu.costop.summation", "", "perf.cpu.costop", "ms", 1},
	{"cpu.latency.average", "", "perf.cpu.latency", "1", 1e-4},
	{"cpu.demand.average", "", "perf.cpu.demand", "MHz", 1},
	{"cpu.usage.average", "", "perf.cpu.usage", "1", 1e-4},
	{"cpu.utilization.average", "", "perf.cpu.utilization", "1", 1e-4},
	{"cpu.coreUtilization.average", "", "perf.cpu.core_utilization", "1", 1e-4},
	{"cpu.reservedCapacity.average", "", "perf.cpu.reserved_capacity", "MHz", 1},
	{"mem.state.latest", "", "perf.memory.state", "1", 1},
	{"mem.vmmemctl.average", "", "perf.memory.ballooned", "By", 1024},
	{"mem.swapused.average", "", "memory.swap_used", "By", 1024},
	{"mem.swapinRate.average", "", "perf.memory.swap_in_rate", "KiBy/s", 1},
	{"mem.swapoutRate.average", "", "perf.memory.swap_out_rate", "KiBy/s", 1},
	{"mem.active.average", "", "perf.memory.active", "By", 1024},
	{"mem.consumed.average", "", "perf.memory.consumed", "By", 1024},
	{"mem.granted.average", "", "perf.memory.granted", "By", 1024},
	{"mem.compressed.average", "", "perf.memory.compressed", "By", 1024},
	{"mem.latency.average", "", "perf.memory.latency", "1", 1e-4},
	{"mem.shared.average", "", "perf.memory.shared", "By", 1024},
	{"mem.sharedcommon.average", "", "perf.memory.shared_saved", "By", 1024},
	{"mem.overhead.average", "", "perf.memory.overhead", "By", 1024},
	{"mem.sysUsage.average", "", "perf.memory.vmkernel", "By", 1024},
	{"mem.unreserved.average", "", "perf.memory.unreserved", "By", 1024},
	{"disk.usage.average", "", "perf.disk.usage", "KiBy/s", 1},
	{"disk.read.average", "", "perf.disk.read", "KiBy/s", 1},
	{"disk.write.average", "", "perf.disk.write", "KiBy/s", 1},
	{"disk.numberReadAveraged.average", "", "perf.disk.read_iops", "1/s", 1},
	{"disk.numberWriteAveraged.average", "", "perf.disk.write_iops", "1/s", 1},
	{"disk.commandsAveraged.average", "", "perf.disk.commands", "1/s", 1},
	{"disk.totalLatency.average", "", "disk.latency", "ms", 1},
	{"disk.maxTotalLatency.latest", "", "disk.latency_max", "ms", 1},
	{"disk.deviceLatency.average", "", "perf.disk.latency_device", "ms", 1},
	{"disk.kernelLatency.average", "", "disk.kernel_latency", "ms", 1},
	{"disk.queueLatency.average", "", "perf.disk.latency_queue", "ms", 1},
	{"disk.commandsAborted.summation", "", "perf.disk.commands_aborted", "1", 1},
	{"disk.busResets.summation", "", "perf.disk.bus_resets", "1", 1},
	{"net.usage.average", "", "perf.net.usage", "KiBy/s", 1},
	{"net.received.average", "", "net.received", "KiBy/s", 1},
	{"net.transmitted.average", "", "net.transmitted", "KiBy/s", 1},
	{"net.packetsRx.summation", "", "perf.net.packets_rx", "1", 1},
	{"net.packetsTx.summation", "", "perf.net.packets_tx", "1", 1},
	{"net.droppedRx.summation", "", "perf.net.dropped_rx", "1", 1},
	{"net.droppedTx.summation", "", "perf.net.dropped_tx", "1", 1},
	{"net.errorsRx.summation", "", "perf.net.errors_rx", "1", 1},
	{"net.errorsTx.summation", "", "perf.net.errors_tx", "1", 1},
	{"power.power.average", "", "perf.power", "W", 1},
}

// corePerf is per-core usage; its instances are the logical CPU numbers.
var corePerf = []perfSpec{{"cpu.usage.average", "*", "usage", "1", 1e-4}}

var nicPerf = []perfSpec{
	{"net.received.average", "*", "net.received", "KiBy/s", 1},
	{"net.transmitted.average", "*", "net.transmitted", "KiBy/s", 1},
	{"net.packetsRx.summation", "*", "net.packets_rx", "{packet}", 1},
	{"net.packetsTx.summation", "*", "net.packets_tx", "{packet}", 1},
	{"net.errorsRx.summation", "*", "net.errors_rx", "{error}", 1},
	{"net.errorsTx.summation", "*", "net.errors_tx", "{error}", 1},
	{"net.droppedRx.summation", "*", "net.dropped_rx", "{packet}", 1},
	{"net.droppedTx.summation", "*", "net.dropped_tx", "{packet}", 1},
}

var datastorePerf = []perfSpec{
	{"datastore.totalReadLatency.average", "*", "latency.read", "ms", 1},
	{"datastore.totalWriteLatency.average", "*", "latency.write", "ms", 1},
	{"datastore.read.average", "*", "read", "KiBy/s", 1},
	{"datastore.write.average", "*", "write", "KiBy/s", 1},
	{"datastore.numberReadAveraged.average", "*", "read_iops", "1/s", 1},
	{"datastore.numberWriteAveraged.average", "*", "write_iops", "1/s", 1},
}

type perfSample struct {
	counter, instance string
	value             float64
}

// perfSampleCount sizes the real-time window to the poll interval as the C++ collector does:
// enough 20-second samples to cover one cycle, at least 1 and at most 15.
func perfSampleCount(interval time.Duration) int32 {
	step := perfIntervalSeconds * time.Second
	return int32(min(max((interval+step-1)/step, 1), 15))
}

// aggregateSamples reduces one series over the window by its rollup: a summation is the total, a
// latest the last reading, anything else the mean. Negative samples are the host's "no data".
func aggregateSamples(counter string, values []int64) (float64, bool) {
	var sum, last float64
	n := 0
	for _, v := range values {
		if v < 0 {
			continue
		}
		sum, last = sum+float64(v), float64(v)
		n++
	}
	switch {
	case n == 0:
		return 0, false
	case strings.HasSuffix(counter, ".summation"):
		return sum, true
	case strings.HasSuffix(counter, ".latest"):
		return last, true
	}
	return sum / float64(n), true
}

// perfMetrics converts window aggregates to metrics per instance ("" for the aggregate series).
func perfMetrics(samples []perfSample, table []perfSpec) map[string]map[string]hostmonitor.Metric {
	out := map[string]map[string]hostmonitor.Metric{}
	for _, s := range samples {
		for _, spec := range table {
			if spec.counter != s.counter || (spec.instance == "") != (s.instance == "") {
				continue
			}
			if out[s.instance] == nil {
				out[s.instance] = map[string]hostmonitor.Metric{}
			}
			out[s.instance][spec.metric] = gauge(s.value*spec.scale, spec.unit)
		}
	}
	return out
}

type perfTarget struct {
	ref types.ManagedObjectReference
	row *hostmonitor.Record
}

type perfPlan struct {
	samples    int32
	hosts, vms []perfTarget
	managed    bool                           // the VMs come through a vCenter: managedVMPerf
	nics       map[string]*hostmonitor.Record // host moref + "\x00" + device
	datastores map[string]*hostmonitor.Record // datastore uuid
}

// queryPerformance fills perf metrics into the planned records. It returns an error when any
// part could not be read; whatever was read stays applied.
func queryPerformance(ctx context.Context, c *vim25.Client, plan perfPlan) error {
	if len(plan.hosts) == 0 && len(plan.vms) == 0 {
		return nil
	}
	ctx, cancel := context.WithTimeout(ctx, perfTimeout)
	defer cancel()
	manager := performance.NewManager(c)
	byName, err := manager.CounterInfoByName(ctx)
	if err != nil {
		return err
	}
	names := make(map[int32]string, len(byName))
	for name, info := range byName {
		names[info.Key] = name
	}
	failed := false
	if len(plan.hosts) > 0 {
		ids, err := metricIDs(ctx, manager, byName, plan.hosts[0].ref, slices.Concat(hostPerf, corePerf, nicPerf, datastorePerf))
		if err != nil {
			return err
		}
		stores := map[string][]map[string]hostmonitor.Metric{}
		for start := 0; start < len(plan.hosts); start += hostPerfBatch {
			batch := plan.hosts[start:min(start+hostPerfBatch, len(plan.hosts))]
			series, samples, err := queryEntities(ctx, manager, batch, ids, names, plan.samples)
			if err != nil {
				if ctx.Err() != nil || start == 0 && len(batch) == len(plan.hosts) {
					return cmp.Or(ctx.Err(), err)
				}
				failed = true
				continue
			}
			for _, h := range batch {
				applyHostSamples(h, series[h.ref.Value], samples, plan, stores)
			}
		}
		applyDatastoreSamples(plan, stores)
	}
	var vms []perfTarget
	perHost := map[string]int{}
	for _, vm := range plan.vms {
		host := attrText(*vm.row, "host")
		if perHost[host] >= maxPerfVMs {
			failed = true
			continue
		}
		perHost[host]++
		vms = append(vms, vm)
	}
	table := vmPerf
	if plan.managed {
		table = managedVMPerf
	}
	if len(vms) > 0 {
		ids, err := metricIDs(ctx, manager, byName, vms[0].ref, table)
		if err != nil {
			return err
		}
		for start := 0; start < len(vms); start += perfBatch {
			batch := vms[start:min(start+perfBatch, len(vms))]
			series, _, err := queryEntities(ctx, manager, batch, ids, names, plan.samples)
			if err != nil {
				if ctx.Err() != nil {
					return ctx.Err()
				}
				failed = true
				continue
			}
			for _, vm := range batch {
				for instance, metrics := range perfMetrics(series[vm.ref.Value], table) {
					for metric, m := range metrics {
						if instance != "" { // a virtual disk: the VM's figure is the sum over its disks
							m.Value += vm.row.Metrics[metric].Value
						}
						vm.row.Metrics[metric] = m
					}
				}
			}
		}
	}
	if failed {
		return errors.New("performance counters were only partly collected")
	}
	return nil
}

func applyHostSamples(h perfTarget, samples []perfSample, window int, plan perfPlan, stores map[string][]map[string]hostmonitor.Metric) {
	host := perfMetrics(samples, hostPerf)[""]
	for metric, m := range host {
		h.row.Metrics[metric] = m
	}
	if len(samples) > 0 { // the window every series of the host covers, its NICs' too
		h.row.Attributes["perf_sample_count"] = window
		h.row.Attributes["perf_window_seconds"] = window * perfIntervalSeconds
		h.row.Attributes["perf_interval_seconds"] = perfIntervalSeconds
	}
	var cores []any
	for core, metrics := range perfMetrics(samples, corePerf) {
		if m, ok := metrics["usage"]; ok && core != "" {
			cores = append(cores, map[string]any{"core": core, "usage": m.Value})
		}
	}
	if len(cores) > 0 {
		sort.Slice(cores, func(i, j int) bool {
			return coreLess(cores[i].(map[string]any)["core"].(string), cores[j].(map[string]any)["core"].(string))
		})
		h.row.Attributes["core_usage"] = cores
	}
	for device, metrics := range perfMetrics(samples, nicPerf) {
		if nic := plan.nics[h.ref.Value+"\x00"+device]; nic != nil {
			for metric, m := range metrics {
				nic.Metrics[metric] = m
			}
		}
	}
	for uuid, metrics := range perfMetrics(samples, datastorePerf) {
		if plan.datastores[uuid] != nil {
			stores[uuid] = append(stores[uuid], metrics)
		}
	}
}

// applyDatastoreSamples combines what every host reported for a datastore: throughput and IOPS add
// up, latency is weighted by each host's IOPS (a plain mean when no host did I/O).
func applyDatastoreSamples(plan perfPlan, stores map[string][]map[string]hostmonitor.Metric) {
	for uuid, hosts := range stores {
		ds := plan.datastores[uuid]
		for _, key := range []string{"read", "write", "read_iops", "write_iops"} {
			var sum float64
			unit := ""
			for _, h := range hosts {
				if m, ok := h[key]; ok {
					sum, unit = sum+m.Value, m.Unit
				}
			}
			if unit != "" {
				ds.Metrics[key] = gauge(sum, unit)
			}
		}
		weighted := false
		for _, dir := range []string{"read", "write"} {
			var weightedSum, iops, plain float64
			n := 0
			for _, h := range hosts {
				lat, ok := h["latency."+dir]
				if !ok {
					continue
				}
				n++
				plain += lat.Value
				if io, ok := h[dir+"_iops"]; ok {
					weightedSum += lat.Value * io.Value
					iops += io.Value
				}
			}
			switch {
			case n == 0:
				continue
			case iops > 0:
				ds.Metrics["latency."+dir] = gauge(weightedSum/iops, "ms")
				weighted = true
			default:
				ds.Metrics["latency."+dir] = gauge(plain/float64(n), "ms")
			}
		}
		ds.Metrics["hosts_reporting"] = gauge(float64(len(hosts)), "1")
		ds.Attributes["latency_method"] = map[bool]string{true: "iops_weighted", false: "unweighted_no_io"}[weighted]
	}
}

// metricIDs lists the wanted counters the entity actually publishes; asking for one it does not
// fails the whole query.
func metricIDs(ctx context.Context, m *performance.Manager, byName map[string]*types.PerfCounterInfo, entity types.ManagedObjectReference, table []perfSpec) ([]types.PerfMetricId, error) {
	available, err := m.AvailableMetric(ctx, entity, perfIntervalSeconds)
	if err != nil {
		return nil, err
	}
	have := map[int32]map[string]bool{}
	for _, id := range available {
		if have[id.CounterId] == nil {
			have[id.CounterId] = map[string]bool{}
		}
		have[id.CounterId][id.Instance] = true
	}
	var ids []types.PerfMetricId
	seen := map[types.PerfMetricId]bool{}
	for _, spec := range table {
		info := byName[spec.counter]
		if info == nil {
			continue
		}
		instances := have[info.Key]
		if spec.instance == "" && !instances[""] || spec.instance == "*" && len(instances) == 0 {
			continue
		}
		id := types.PerfMetricId{CounterId: info.Key, Instance: spec.instance}
		if !seen[id] {
			seen[id] = true
			ids = append(ids, id)
		}
	}
	return ids, nil
}

// queryEntities reads up to samples real-time samples per series and aggregates each over that
// window. It also returns the most samples any entity reported, the window the figures cover.
func queryEntities(ctx context.Context, m *performance.Manager, targets []perfTarget, ids []types.PerfMetricId, names map[int32]string, samples int32) (map[string][]perfSample, int, error) {
	out := map[string][]perfSample{}
	window := 0
	if len(ids) == 0 {
		return out, window, nil
	}
	specs := make([]types.PerfQuerySpec, len(targets))
	for i, t := range targets {
		specs[i] = types.PerfQuerySpec{Entity: t.ref, MetricId: ids, MaxSample: max(samples, 1), IntervalId: perfIntervalSeconds}
	}
	result, err := m.Query(ctx, specs)
	if err != nil {
		return nil, 0, err
	}
	for _, base := range result {
		entity, ok := base.(*types.PerfEntityMetric)
		if !ok {
			continue
		}
		window = max(window, len(entity.SampleInfo))
		for _, v := range entity.Value {
			series, ok := v.(*types.PerfMetricIntSeries)
			if !ok {
				continue
			}
			name := names[series.Id.CounterId]
			if name == "" {
				continue
			}
			if value, ok := aggregateSamples(name, series.Value); ok {
				out[entity.Entity.Value] = append(out[entity.Entity.Value], perfSample{name, series.Id.Instance, value})
			}
		}
	}
	return out, window, nil
}

// coreLess orders logical CPUs numerically, any non-numeric instance after them.
func coreLess(a, b string) bool {
	x, errA := strconv.Atoi(a)
	y, errB := strconv.Atoi(b)
	if errA == nil && errB == nil {
		return x < y
	}
	if (errA == nil) != (errB == nil) {
		return errA == nil
	}
	return a < b
}
