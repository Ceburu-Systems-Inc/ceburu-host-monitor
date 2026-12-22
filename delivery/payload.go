package delivery

import (
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"os"
	"path/filepath"
	"reflect"
	"sort"
	"strconv"
	"strings"
	"time"

	logscollector "go.opentelemetry.io/proto/otlp/collector/logs/v1"
	metricscollector "go.opentelemetry.io/proto/otlp/collector/metrics/v1"
	common "go.opentelemetry.io/proto/otlp/common/v1"
	logs "go.opentelemetry.io/proto/otlp/logs/v1"
	metrics "go.opentelemetry.io/proto/otlp/metrics/v1"
	resource "go.opentelemetry.io/proto/otlp/resource/v1"
	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/proto"

	hm "github.com/Ceburu-Systems-Inc/ceburu-host-monitor"
	hostmonitor "github.com/Ceburu-Systems-Inc/ceburu-host-monitor"
)

// PermanentError requires operator repair; retrying the same OTLP request is unsafe.
// Raw receiver error text is deliberately excluded.
type PermanentError struct {
	Code       string
	StatusCode int
	Rejected   int64
}

func (e *PermanentError) Error() string { return "telemetry export stopped: " + e.Code }

type exportSection struct {
	signal string
	count  int
	encode func(int, int) ([]byte, error)
}
type exportChunk struct{ section, start, end int }
type exportPlan struct {
	sections []exportSection
	chunks   []exportChunk
}

func (h *HTTP) acquire(ctx context.Context) error {
	select {
	case h.slots <- struct{}{}:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

func (h *HTTP) Write(ctx context.Context, b hm.Batch) error {
	ctx, cancel := context.WithTimeout(ctx, h.config.Timeout)
	defer cancel()
	if err := h.acquire(ctx); err != nil {
		return err
	}
	defer func() { <-h.slots }()
	data, err := encodeBatch(b, h.config.MaxBatchBytes)
	if err != nil {
		return err
	}
	return h.export(ctx, b, data)
}

// ValidateBatch lets the spool reject unexportable items before acknowledging them.
func (h *HTTP) ValidateBatch(ctx context.Context, b hm.Batch) error {
	ctx, cancel := context.WithTimeout(ctx, h.config.Timeout)
	defer cancel()
	if err := h.acquire(ctx); err != nil {
		return err
	}
	defer func() { <-h.slots }()
	data, err := encodeBatch(b, h.config.MaxBatchBytes)
	if err != nil {
		return err
	}
	_, err = h.plan(ctx, b, data)
	return err
}

// The raw spool path retains exact JSON numbers before format conversion.
func (h *HTTP) writeJSON(ctx context.Context, data []byte) error {
	ctx, cancel := context.WithTimeout(ctx, h.config.Timeout)
	defer cancel()
	if err := h.acquire(ctx); err != nil {
		return err
	}
	defer func() { <-h.slots }()
	if len(data) > h.config.MaxBatchBytes {
		return &PermanentError{Code: "input_limit"}
	}
	var b hm.Batch
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.UseNumber()
	if err := decoder.Decode(&b); err != nil {
		return &PermanentError{Code: "invalid_batch"}
	}
	if err := decoder.Decode(new(any)); !errors.Is(err, io.EOF) || b.ID == "" {
		return &PermanentError{Code: "invalid_batch"}
	}
	return h.export(ctx, b, data)
}

func (h *HTTP) export(ctx context.Context, b hm.Batch, data []byte) error {
	plan, err := h.plan(ctx, b, data)
	if err != nil {
		return err
	}
	for i, chunk := range plan.chunks {
		if err := ctx.Err(); err != nil {
			return err
		}
		section := plan.sections[chunk.section]
		payload, err := section.encode(chunk.start, chunk.end)
		if err != nil {
			return err
		}
		wire, err := h.wire(payload)
		if err != nil {
			return err
		}
		if err := h.post(ctx, section.signal, b.ID, i, len(plan.chunks), wire); err != nil {
			return err
		}
	}
	return nil
}

func (h *HTTP) plan(ctx context.Context, b hm.Batch, raw []byte) (exportPlan, error) {
	var plan exportPlan
	if h.config.Format == "json" {
		n := len(b.Records) + len(b.Changes)
		plan.sections = []exportSection{{count: max(1, n), encode: func(start, end int) ([]byte, error) {
			if start == 0 && end == max(1, n) {
				return raw, nil
			}
			part := b
			part.Records = b.Records[min(start, len(b.Records)):min(end, len(b.Records))]
			part.Changes = b.Changes[max(0, start-len(b.Records)):max(0, end-len(b.Records))]
			return json.Marshal(part)
		}}}
	} else {
		var err error
		var o otlpBatch
		if o, err = h.newBatch(b); err == nil {
			plan.sections = otlpSections(o, h.config.Format)
		}
		if err != nil {
			return plan, err
		}
	}
	// Preflight every chunk before the first request. Keep only ranges, rather
	// than all encoded/gzipped payloads, to bound memory for large inventories.
	for index, section := range plan.sections {
		for start := 0; start < section.count; {
			end := min(start+h.config.MaxItems, section.count)
			for {
				if err := ctx.Err(); err != nil {
					return plan, err
				}
				data, err := section.encode(start, end)
				if err != nil {
					return plan, err
				}
				_, err = h.wire(data)
				if err == nil {
					break
				}
				if end-start == 1 {
					return plan, err
				}
				end = start + (end-start)/2
			}
			plan.chunks = append(plan.chunks, exportChunk{index, start, end})
			start = end
		}
	}
	return plan, nil
}

// limitedBuffer prevents even incompressible gzip output from exceeding its budget.
type limitedBuffer struct {
	bytes.Buffer
	limit int
}

func (b *limitedBuffer) Write(data []byte) (int, error) {
	if len(data) > b.limit-b.Len() {
		return 0, &PermanentError{Code: "wire_limit"}
	}
	return b.Buffer.Write(data)
}
func (h *HTTP) wire(data []byte) ([]byte, error) {
	if len(data) > h.config.MaxPayloadBytes {
		return nil, &PermanentError{Code: "payload_limit"}
	}
	if !h.config.Gzip {
		if len(data) > h.config.MaxWireBytes {
			return nil, &PermanentError{Code: "wire_limit"}
		}
		return data, nil
	}
	buffer := &limitedBuffer{limit: h.config.MaxWireBytes}
	var z *gzip.Writer
	select {
	case z = <-h.compressors:
		z.Reset(buffer)
	default:
		z, _ = gzip.NewWriterLevel(buffer, gzip.BestSpeed)
	}
	defer func() {
		z.Reset(io.Discard)
		select {
		case h.compressors <- z:
		default:
		}
	}()
	if _, err := z.Write(data); err != nil {
		return nil, err
	}
	if err := z.Close(); err != nil {
		return nil, err
	}
	return buffer.Bytes(), nil
}

// errDoesNotFit means the batches together exceed one request's item or byte limits; send fewer.
var errDoesNotFit = errors.New("batches do not fit one request")

// exportMany sends several whole batches as one request per signal. This is the spool's batching:
// native JSON becomes NDJSON (one batch per line), OTLP one resource per batch. raws are the
// batches' spooled JSON, so exact numbers survive. X-Ceburu-Batch-ID lists every batch ID.
func (h *HTTP) exportMany(ctx context.Context, batches []hm.Batch, raws [][]byte) error {
	ctx, cancel := context.WithTimeout(ctx, h.config.Timeout)
	defer cancel()
	if err := h.acquire(ctx); err != nil {
		return err
	}
	defer func() { <-h.slots }()
	ids, items := make([]string, len(batches)), 0
	for i, b := range batches {
		ids[i] = b.ID
		items += max(1, len(b.Records)+len(b.Changes))
	}
	if items > h.config.MaxItems {
		return errDoesNotFit
	}
	type request struct {
		signal string
		body   []byte
	}
	var requests []request
	if h.config.Format == "json" {
		requests = []request{{"", bytes.Join(raws, []byte{'\n'})}}
	} else {
		logsRequest, metricsRequest := &logscollector.ExportLogsServiceRequest{}, &metricscollector.ExportMetricsServiceRequest{}
		for _, b := range batches {
			o, err := h.newBatch(b)
			if err != nil {
				return err
			}
			if len(o.entries) > 0 {
				logsRequest.ResourceLogs = append(logsRequest.ResourceLogs, o.logs(0, len(o.entries)))
			}
			if len(o.points) > 0 {
				metricsRequest.ResourceMetrics = append(metricsRequest.ResourceMetrics, o.metrics(0, len(o.points)))
			}
			for _, m := range o.managed {
				if len(m.points) > 0 {
					metricsRequest.ResourceMetrics = append(metricsRequest.ResourceMetrics, m.metrics(0, len(m.points)))
				}
			}
		}
		for _, r := range []struct {
			signal  string
			message proto.Message
			used    bool
		}{{"logs", logsRequest, len(logsRequest.ResourceLogs) > 0}, {"metrics", metricsRequest, len(metricsRequest.ResourceMetrics) > 0}} {
			if !r.used {
				continue
			}
			body, err := otlpEncode(h.config.Format, r.message)
			if err != nil {
				return err
			}
			requests = append(requests, request{r.signal, body})
		}
	}
	wires := make([][]byte, len(requests))
	for i, r := range requests { // check every request fits before sending any
		wire, err := h.wire(r.body)
		var limit *PermanentError
		if errors.As(err, &limit) && (limit.Code == "payload_limit" || limit.Code == "wire_limit") {
			return errDoesNotFit
		}
		if err != nil {
			return err
		}
		wires[i] = append([]byte(nil), wire...)
	}
	for i, r := range requests {
		if err := h.post(ctx, r.signal, strings.Join(ids, ","), 0, 1, wires[i]); err != nil {
			return err
		}
	}
	return nil
}

const defaultBatchBytes = 4 << 20
const largestBatchBytes = 64 << 20

var ErrCapacity = errors.New("delivery capacity exhausted")

func batchLimit(n int) (int, error) {
	if n == 0 {
		return defaultBatchBytes, nil
	}
	if n < 256 || n > largestBatchBytes {
		return 0, fmt.Errorf("max batch bytes must be between 256 and %d", largestBatchBytes)
	}
	return n, nil
}

func encodeBatch(b hostmonitor.Batch, limit int) ([]byte, error) {
	if b.ID == "" {
		return nil, errors.New("batch ID is required")
	}
	remaining := int64(limit)
	// Reject oversized input strings and collections before json.Marshal builds its buffer.
	if !fits(reflect.ValueOf(b), &remaining, 0) {
		return nil, fmt.Errorf("batch exceeds %d bytes or JSON nesting limit", limit)
	}
	data, err := json.Marshal(b)
	if err != nil {
		return nil, fmt.Errorf("encode batch: %w", err)
	}
	if len(data) > limit {
		return nil, fmt.Errorf("batch exceeds %d bytes", limit)
	}
	return data, nil
}

func fits(v reflect.Value, left *int64, depth int) bool {
	if depth > 64 {
		return false
	}
	if !v.IsValid() {
		return true
	}
	if v.Type() == reflect.TypeOf(time.Time{}) {
		return true
	}
	switch v.Kind() {
	case reflect.Interface, reflect.Pointer:
		if !v.IsNil() {
			return fits(v.Elem(), left, depth+1)
		}
	case reflect.String:
		*left -= int64(v.Len())
	case reflect.Slice, reflect.Array:
		*left -= int64(v.Len())
		if *left < 0 {
			return false
		}
		for i := 0; i < v.Len(); i++ {
			if !fits(v.Index(i), left, depth+1) {
				return false
			}
		}
	case reflect.Map:
		*left -= int64(v.Len()) * 3
		if *left < 0 {
			return false
		}
		it := v.MapRange()
		for it.Next() {
			if !fits(it.Key(), left, depth+1) || !fits(it.Value(), left, depth+1) {
				return false
			}
		}
	case reflect.Struct:
		for i := 0; i < v.NumField(); i++ {
			if v.Type().Field(i).PkgPath == "" && !fits(v.Field(i), left, depth+1) {
				return false
			}
		}
	}
	return *left >= 0
}

func rejectSymlinks(path string) error {
	abs, err := filepath.Abs(path)
	if err != nil {
		return err
	}
	for current := abs; ; current = filepath.Dir(current) {
		info, e := os.Lstat(current)
		if e != nil && !os.IsNotExist(e) {
			return e
		}
		if e == nil && info.Mode()&os.ModeSymlink != 0 {
			return fmt.Errorf("delivery path contains symlink: %s", current)
		}
		if filepath.Dir(current) == current {
			break
		}
	}
	return nil
}

func numberAttribute(key string, value float64) *common.KeyValue {
	return &common.KeyValue{Key: key, Value: &common.AnyValue{Value: &common.AnyValue_DoubleValue{DoubleValue: value}}}
}

func textAttribute(key, value string) *common.KeyValue {
	return &common.KeyValue{Key: key, Value: &common.AnyValue{Value: &common.AnyValue_StringValue{StringValue: value}}}
}

// otlpBatch is one telemetry batch as OTLP: one resource, its log records and its metric points.
// Several batches can share a request; each keeps its own resource.
type otlpBatch struct {
	res     *resource.Resource
	scope   *common.InstrumentationScope
	entries []*logs.LogRecord
	points  []*metrics.Metric
	// managed are the hosts a vCenter batch collects, each with a resource of its own.
	managed []otlpBatch
}

func newOTLPBatch(b hm.Batch) (otlpBatch, error) {
	if b.ObservedAt.IsZero() || b.ObservedAt.Unix() < 0 || b.ObservedAt.After(time.Unix(0, math.MaxInt64)) {
		return otlpBatch{}, &PermanentError{Code: "invalid_timestamp"}
	}
	at := uint64(b.ObservedAt.UnixNano())
	scope := &common.InstrumentationScope{Name: "github.com/Ceburu-Systems-Inc/ceburu-host-monitor", Version: hm.SchemaVersion}
	var entries []*logs.LogRecord
	addLog := func(kind string, value any) error {
		body, err := json.Marshal(value)
		if err != nil {
			return &PermanentError{Code: "invalid_record"}
		}
		severity := logs.SeverityNumber_SEVERITY_NUMBER_INFO
		if kind == "health" && b.Health.Status == "failed" {
			severity = logs.SeverityNumber_SEVERITY_NUMBER_ERROR
		} else if kind == "health" && (b.Health.Partial || b.Health.Status == "partial") {
			severity = logs.SeverityNumber_SEVERITY_NUMBER_WARN
		}
		entries = append(entries, &logs.LogRecord{TimeUnixNano: at, ObservedTimeUnixNano: at, SeverityNumber: severity,
			Body:       &common.AnyValue{Value: &common.AnyValue_StringValue{StringValue: string(body)}},
			Attributes: []*common.KeyValue{textAttribute("ceburu.batch.id", b.ID), textAttribute("ceburu.schema_version", b.SchemaVersion), textAttribute("ceburu.group", string(b.Group)), textAttribute("ceburu.item.type", kind), textAttribute("ceburu.item.index", strconv.Itoa(len(entries)))},
		})
		return nil
	}
	if err := addLog("health", b.Health); err != nil {
		return otlpBatch{}, err
	}
	var points []*metrics.Metric
	var managed []otlpBatch
	seen := map[string]bool{}
	mapped := legacyMapped(b)
	if mapped {
		recs := batchRecords(b)
		points = legacyMetrics(b, recs, at)
		if vcenterBatch(b, recs) {
			for _, h := range managedHosts(b, recs, at) {
				managed = append(managed, otlpBatch{res: &resource.Resource{Attributes: h.attrs}, scope: scope, points: h.points})
			}
		}
	}
	addMetrics := func(record hm.Record) error {
		if mapped || seen[record.ID] {
			return nil
		}
		seen[record.ID] = true
		for _, name := range sortedKeys(record.Metrics) {
			m := record.Metrics[name]
			if name == "" || m.Unit == "" || math.IsNaN(m.Value) || math.IsInf(m.Value, 0) || m.Type != "gauge" && m.Type != "counter" || m.Type == "counter" && m.Value < 0 {
				return &PermanentError{Code: "invalid_metric"}
			}
			point := &metrics.NumberDataPoint{TimeUnixNano: at, Attributes: []*common.KeyValue{textAttribute("ceburu.record.id", record.ID)}, Value: &metrics.NumberDataPoint_AsDouble{AsDouble: m.Value}}
			metric := &metrics.Metric{Name: "ceburu.host." + string(b.Group) + "." + name, Unit: m.Unit}
			if m.Type == "gauge" {
				metric.Data = &metrics.Metric_Gauge{Gauge: &metrics.Gauge{DataPoints: []*metrics.NumberDataPoint{point}}}
			} else {
				metric.Data = &metrics.Metric_Sum{Sum: &metrics.Sum{AggregationTemporality: metrics.AggregationTemporality_AGGREGATION_TEMPORALITY_CUMULATIVE, IsMonotonic: true, DataPoints: []*metrics.NumberDataPoint{point}}}
			}
			points = append(points, metric)
		}
		return nil
	}
	for _, record := range b.Records {
		if err := addLog("record", record); err != nil {
			return otlpBatch{}, err
		}
		if err := addMetrics(record); err != nil {
			return otlpBatch{}, err
		}
	}
	for _, change := range b.Changes {
		if err := addLog("change", change); err != nil {
			return otlpBatch{}, err
		}
		if change.Record != nil {
			if err := addMetrics(*change.Record); err != nil {
				return otlpBatch{}, err
			}
		}
	}
	return otlpBatch{res: &resource.Resource{Attributes: legacyResource(b)}, scope: scope, entries: entries, points: points, managed: managed}, nil
}

func (o otlpBatch) logs(start, end int) *logs.ResourceLogs {
	return &logs.ResourceLogs{Resource: o.res, ScopeLogs: []*logs.ScopeLogs{{Scope: o.scope, LogRecords: o.entries[start:end]}}}
}

// metrics coalesces points with the same descriptor inside one request.
func (o otlpBatch) metrics(start, end int) *metrics.ResourceMetrics {
	merged := []*metrics.Metric{}
	positions := map[string]int{}
	for _, point := range o.points[start:end] {
		key := point.Name + "\x00" + point.Unit + "\x00" + strconv.FormatBool(point.GetSum() != nil)
		position, exists := positions[key]
		if !exists {
			positions[key] = len(merged)
			merged = append(merged, proto.Clone(point).(*metrics.Metric))
			continue
		}
		if point.GetSum() != nil {
			merged[position].GetSum().DataPoints = append(merged[position].GetSum().DataPoints, point.GetSum().DataPoints...)
		} else {
			merged[position].GetGauge().DataPoints = append(merged[position].GetGauge().DataPoints, point.GetGauge().DataPoints...)
		}
	}
	return &metrics.ResourceMetrics{Resource: o.res, ScopeMetrics: []*metrics.ScopeMetrics{{Scope: o.scope, Metrics: merged}}}
}

func otlpEncode(format string, message proto.Message) ([]byte, error) {
	if format == "otlp_json" {
		return (protojson.MarshalOptions{UseEnumNumbers: true}).Marshal(message)
	}
	return (proto.MarshalOptions{Deterministic: true}).Marshal(message)
}

// otlpSections splits one batch into item ranges for the planner.
func otlpSections(o otlpBatch, format string) []exportSection {
	var sections []exportSection
	if len(o.entries) > 0 {
		sections = append(sections, exportSection{signal: "logs", count: len(o.entries), encode: func(start, end int) ([]byte, error) {
			return otlpEncode(format, &logscollector.ExportLogsServiceRequest{ResourceLogs: []*logs.ResourceLogs{o.logs(start, end)}})
		}})
	}
	if len(o.points) > 0 {
		sections = append(sections, exportSection{signal: "metrics", count: len(o.points), encode: func(start, end int) ([]byte, error) {
			return otlpEncode(format, &metricscollector.ExportMetricsServiceRequest{ResourceMetrics: []*metrics.ResourceMetrics{o.metrics(start, end)}})
		}})
	}
	for _, h := range o.managed {
		sections = append(sections, otlpSections(h, format)...)
	}
	return sections
}

// newBatch is newOTLPBatch plus what this output adds: config_id on the resource and no logs when metrics only.
func (h *HTTP) newBatch(b hm.Batch) (otlpBatch, error) {
	o, err := newOTLPBatch(b)
	if err != nil {
		return o, err
	}
	if h.config.ConfigID != "" {
		o.res.Attributes = append(o.res.Attributes, textAttribute("config_id", h.config.ConfigID))
		for _, m := range o.managed {
			m.res.Attributes = append(m.res.Attributes, textAttribute("config_id", h.config.ConfigID))
		}
	}
	if h.config.MetricsOnly {
		o.entries = nil
	}
	return o, nil
}

func sortedKeys[V any](values map[string]V) []string {
	keys := make([]string, 0, len(values))
	for key := range values {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	return keys
}
