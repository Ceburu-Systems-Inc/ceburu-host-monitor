package hypervisor

import (
	"context"
	"errors"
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
	maxPerfHosts        = 8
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
}

var hostPerf = []perfSpec{
	{"mem.swapused.average", "", "memory.swap_used", "By", 1024},
	{"disk.maxTotalLatency.latest", "", "disk.latency_max", "ms", 1},
	{"disk.totalLatency.average", "", "disk.latency", "ms", 1},
	{"disk.kernelLatency.average", "", "disk.kernel_latency", "ms", 1},
	{"net.received.average", "", "net.received", "KiBy/s", 1},
	{"net.transmitted.average", "", "net.transmitted", "KiBy/s", 1},
}

var nicPerf = []perfSpec{
	{"net.received.average", "*", "net.received", "KiBy/s", 1},
	{"net.transmitted.average", "*", "net.transmitted", "KiBy/s", 1},
	{"net.errorsRx.summation", "*", "net.errors_rx", "{error}", 1},
	{"net.errorsTx.summation", "*", "net.errors_tx", "{error}", 1},
}

var datastorePerf = []perfSpec{
	{"datastore.totalReadLatency.average", "*", "latency.read", "ms", 1},
	{"datastore.totalWriteLatency.average", "*", "latency.write", "ms", 1},
}

type perfSample struct {
	counter, instance string
	value             float64
}

// perfMetrics converts samples to metrics per instance ("" for the aggregate series). A negative
// value is the host's "no data" marker and is dropped rather than reported as zero.
func perfMetrics(samples []perfSample, table []perfSpec) map[string]map[string]hostmonitor.Metric {
	out := map[string]map[string]hostmonitor.Metric{}
	for _, s := range samples {
		if s.value < 0 {
			continue
		}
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
	hosts, vms []perfTarget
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
		hosts := plan.hosts
		if len(hosts) > maxPerfHosts {
			hosts, failed = hosts[:maxPerfHosts], true
		}
		ids, err := metricIDs(ctx, manager, byName, hosts[0].ref, append(append(append([]perfSpec{}, hostPerf...), nicPerf...), datastorePerf...))
		if err != nil {
			return err
		}
		series, err := queryEntities(ctx, manager, hosts, ids, names)
		if err != nil {
			return err
		}
		for _, h := range hosts {
			applyHostSamples(h, series[h.ref.Value], plan)
		}
	}
	vms := plan.vms
	if len(vms) > maxPerfVMs {
		vms, failed = vms[:maxPerfVMs], true
	}
	if len(vms) > 0 {
		ids, err := metricIDs(ctx, manager, byName, vms[0].ref, vmPerf)
		if err != nil {
			return err
		}
		for start := 0; start < len(vms); start += perfBatch {
			batch := vms[start:min(start+perfBatch, len(vms))]
			series, err := queryEntities(ctx, manager, batch, ids, names)
			if err != nil {
				if ctx.Err() != nil {
					return ctx.Err()
				}
				failed = true
				continue
			}
			for _, vm := range batch {
				for metric, m := range perfMetrics(series[vm.ref.Value], vmPerf)[""] {
					vm.row.Metrics[metric] = m
				}
			}
		}
	}
	if failed {
		return errors.New("performance counters were only partly collected")
	}
	return nil
}

func applyHostSamples(h perfTarget, samples []perfSample, plan perfPlan) {
	for metric, m := range perfMetrics(samples, hostPerf)[""] {
		h.row.Metrics[metric] = m
	}
	for device, metrics := range perfMetrics(samples, nicPerf) {
		if nic := plan.nics[h.ref.Value+"\x00"+device]; nic != nil {
			for metric, m := range metrics {
				nic.Metrics[metric] = m
			}
		}
	}
	for uuid, metrics := range perfMetrics(samples, datastorePerf) {
		if ds := plan.datastores[uuid]; ds != nil {
			for metric, m := range metrics {
				ds.Metrics[metric] = m
			}
		}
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

func queryEntities(ctx context.Context, m *performance.Manager, targets []perfTarget, ids []types.PerfMetricId, names map[int32]string) (map[string][]perfSample, error) {
	out := map[string][]perfSample{}
	if len(ids) == 0 {
		return out, nil
	}
	specs := make([]types.PerfQuerySpec, len(targets))
	for i, t := range targets {
		specs[i] = types.PerfQuerySpec{Entity: t.ref, MetricId: ids, MaxSample: 1, IntervalId: perfIntervalSeconds}
	}
	result, err := m.Query(ctx, specs)
	if err != nil {
		return nil, err
	}
	for _, base := range result {
		entity, ok := base.(*types.PerfEntityMetric)
		if !ok {
			continue
		}
		for _, v := range entity.Value {
			series, ok := v.(*types.PerfMetricIntSeries)
			if !ok || len(series.Value) == 0 {
				continue
			}
			name := names[series.Id.CounterId]
			if name == "" {
				continue
			}
			out[entity.Entity.Value] = append(out[entity.Entity.Value], perfSample{name, series.Id.Instance, float64(series.Value[len(series.Value)-1])})
		}
	}
	return out, nil
}
