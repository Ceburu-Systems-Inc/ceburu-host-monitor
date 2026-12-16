package delivery

import (
	"context"
	"log/slog"
	"strconv"
	"time"

	hostmonitor "github.com/Ceburu-Systems-Inc/ceburu-host-monitor"
	metricscollector "go.opentelemetry.io/proto/otlp/collector/metrics/v1"
	common "go.opentelemetry.io/proto/otlp/common/v1"
	metrics "go.opentelemetry.io/proto/otlp/metrics/v1"
	resource "go.opentelemetry.io/proto/otlp/resource/v1"
)

const heartbeatScope = "ceburu.agentless.heartbeat"

// heartbeat sends agentless.probe.alive, the metric the backend reads to mark this agent alive.
func (h *HTTP) heartbeat(ctx context.Context) error {
	ctx, cancel := context.WithTimeout(ctx, h.config.Timeout)
	defer cancel()
	if err := h.acquire(ctx); err != nil {
		return err
	}
	defer func() { <-h.slots }()
	at := uint64(time.Now().UnixNano())
	attrs := []*common.KeyValue{textAttribute("agent.id", h.config.CollectorID), textAttribute("service.name", "ceburu-host-monitor"),
		textAttribute("service.version", hostmonitor.Version), textAttribute("agentless.signal", "agent.heartbeat"), textAttribute("agentless.health.status", "okay")}
	if h.config.ConfigID != "" {
		attrs = append(attrs, textAttribute("config_id", h.config.ConfigID))
	}
	point := &metrics.NumberDataPoint{TimeUnixNano: at, Value: &metrics.NumberDataPoint_AsDouble{AsDouble: 1}}
	request := &metricscollector.ExportMetricsServiceRequest{ResourceMetrics: []*metrics.ResourceMetrics{{
		Resource: &resource.Resource{Attributes: attrs},
		ScopeMetrics: []*metrics.ScopeMetrics{{Scope: &common.InstrumentationScope{Name: heartbeatScope}, Metrics: []*metrics.Metric{
			{Name: "agentless.probe.alive", Unit: "1", Data: &metrics.Metric_Gauge{Gauge: &metrics.Gauge{DataPoints: []*metrics.NumberDataPoint{point}}}}}}},
	}}}
	body, err := otlpEncode(h.config.Format, request)
	if err != nil {
		return err
	}
	wire, err := h.wire(body)
	if err != nil {
		return err
	}
	return h.post(ctx, "metrics", "heartbeat-"+strconv.FormatUint(at, 10), 0, 1, wire)
}

// runHeartbeat sends a heartbeat every interval until ctx ends, logging only when delivery starts or stops failing.
func (h *HTTP) runHeartbeat(ctx context.Context, every time.Duration, logger *slog.Logger) {
	ticker := time.NewTicker(every)
	defer ticker.Stop()
	failing := false
	for {
		err := h.heartbeat(ctx)
		if ctx.Err() != nil {
			return
		}
		if (err != nil) != failing {
			failing = err != nil
			if failing {
				logger.Warn("heartbeat not delivered", "error", err)
			} else {
				logger.Info("heartbeat delivered again")
			}
		}
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
	}
}
