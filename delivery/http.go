package delivery

import (
	"bytes"
	"compress/gzip"
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"strconv"
	"strings"
	"time"

	hostmonitor "github.com/Ceburu-Systems-Inc/ceburu-host-monitor"
	logscollector "go.opentelemetry.io/proto/otlp/collector/logs/v1"
	metricscollector "go.opentelemetry.io/proto/otlp/collector/metrics/v1"
	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/proto"
)

type HTTPConfig struct {
	URL              string
	AllowHTTP        bool
	Token            func(context.Context) (string, error)
	Client           *http.Client
	Gzip             bool
	Timeout          time.Duration
	MaxBatchBytes    int
	Format           string
	MaxItems         int
	MaxPayloadBytes  int
	MaxWireBytes     int
	MaxResponseBytes int
	MaxInFlight      int
	Logger           *slog.Logger
	ConfigID         string
	CollectorID      string
	MetricsOnly      bool
}

type HTTP struct {
	config      HTTPConfig
	client      http.Client
	slots       chan struct{}
	compressors chan *gzip.Writer
}

type HTTPError struct {
	StatusCode int
	RetryAfter time.Duration
}

func (e *HTTPError) Error() string { return fmt.Sprintf("telemetry HTTP status %d", e.StatusCode) }

func NewHTTP(c HTTPConfig) (*HTTP, error) {
	options, err := hostmonitor.NormalizeOutputConfig(hostmonitor.OutputConfig{Endpoint: c.URL, Format: c.Format, AllowHTTP: c.AllowHTTP, Gzip: c.Gzip, MaxItems: c.MaxItems, MaxPayloadBytes: c.MaxPayloadBytes, MaxWireBytes: c.MaxWireBytes, MaxResponseBytes: c.MaxResponseBytes, MaxInFlight: c.MaxInFlight, Timeout: hostmonitor.Duration(c.Timeout), ConfigID: c.ConfigID, MetricsOnly: c.MetricsOnly})
	if err != nil {
		return nil, err
	}
	c.Format = options.Format
	c.MaxItems = options.MaxItems
	c.MaxPayloadBytes = options.MaxPayloadBytes
	c.MaxWireBytes = options.MaxWireBytes
	c.MaxResponseBytes = options.MaxResponseBytes
	c.MaxInFlight = options.MaxInFlight
	c.Timeout = time.Duration(options.Timeout)
	if c.Logger == nil {
		c.Logger = slog.Default()
	}
	if c.URL == "" {
		return nil, errors.New("delivery endpoint is required")
	}
	c.MaxBatchBytes, err = batchLimit(c.MaxBatchBytes)
	if err != nil {
		return nil, err
	}
	client := http.Client{}
	if c.Client != nil {
		client = *c.Client
	}
	if client.Transport == nil {
		client.Transport = &http.Transport{
			Proxy:             http.ProxyFromEnvironment,
			DialContext:       (&net.Dialer{Timeout: 30 * time.Second, KeepAlive: 30 * time.Second}).DialContext,
			ForceAttemptHTTP2: true, MaxIdleConns: 100, IdleConnTimeout: 90 * time.Second,
			TLSHandshakeTimeout: 10 * time.Second, ExpectContinueTimeout: time.Second, MaxResponseHeaderBytes: 64 << 10,
		}
	}
	if tr, ok := client.Transport.(*http.Transport); ok && tr != nil && tr.TLSClientConfig != nil && tr.TLSClientConfig.InsecureSkipVerify {
		return nil, errors.New("TLS verification cannot be disabled")
	}
	// Redirects can disclose telemetry or credentials to another destination.
	client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	return &HTTP{config: c, client: client, slots: make(chan struct{}, c.MaxInFlight), compressors: make(chan *gzip.Writer, c.MaxInFlight)}, nil
}

func (h *HTTP) post(ctx context.Context, signal, batchID string, index, count int, body []byte) error {
	var token string
	if h.config.Token != nil {
		var err error
		token, err = h.config.Token(ctx)
		if err != nil {
			return fmt.Errorf("delivery credential provider: %w", err)
		}
		if token == "" || strings.ContainsAny(token, "\r\n") {
			return errors.New("delivery credential provider returned invalid token")
		}
	}
	endpoint := h.config.URL
	if signal != "" {
		endpoint = strings.TrimRight(endpoint, "/") + "/v1/" + signal
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	if h.config.Format == "otlp_protobuf" {
		req.Header.Set("Content-Type", "application/x-protobuf")
	} else if h.config.Format == "json" && strings.Contains(batchID, ",") {
		req.Header.Set("Content-Type", "application/x-ndjson") // several batches, one per line
	}
	req.Header.Set("X-Ceburu-Batch-ID", batchID)
	req.Header.Set("X-Ceburu-Chunk-Index", strconv.Itoa(index))
	req.Header.Set("X-Ceburu-Chunk-Count", strconv.Itoa(count))
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	if h.config.Gzip {
		req.Header.Set("Content-Encoding", "gzip")
	}
	resp, err := h.client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	reader := io.Reader(resp.Body)
	if resp.Header.Get("Content-Encoding") == "gzip" {
		z, e := gzip.NewReader(resp.Body)
		if e != nil {
			return &PermanentError{Code: "invalid_response"}
		}
		defer z.Close()
		reader = z
	}
	data, err := io.ReadAll(io.LimitReader(reader, int64(h.config.MaxResponseBytes)+1))
	if err != nil {
		return err
	}
	if len(data) > h.config.MaxResponseBytes {
		return &PermanentError{Code: "response_limit"}
	}
	if h.config.Format == "json" && resp.StatusCode >= 200 && resp.StatusCode < 300 {
		return nil
	}
	if h.config.Format != "json" && resp.StatusCode >= 200 && resp.StatusCode < 300 {
		if resp.StatusCode != 200 { // 202 and 204 mean accepted; only a 200 body can report partial rejection
			return nil
		}
		return h.otlpResponse(signal, resp.Header.Get("Content-Type"), data)
	}
	if h.config.Format != "json" && resp.StatusCode != 429 && resp.StatusCode != 502 && resp.StatusCode != 503 && resp.StatusCode != 504 {
		return &PermanentError{Code: "http_status", StatusCode: resp.StatusCode}
	}
	retry := time.Duration(0)
	if seconds, e := strconv.ParseInt(resp.Header.Get("Retry-After"), 10, 64); e == nil && seconds > 0 {
		if seconds > 3600 {
			seconds = 3600
		}
		retry = time.Duration(seconds) * time.Second
	} else if date, e := http.ParseTime(resp.Header.Get("Retry-After")); e == nil {
		retry = time.Until(date)
		if retry < 0 {
			retry = 0
		}
		if retry > time.Hour {
			retry = time.Hour
		}
	}
	return &HTTPError{StatusCode: resp.StatusCode, RetryAfter: retry}
}

func (h *HTTP) otlpResponse(signal, contentType string, data []byte) error {
	var message proto.Message
	if signal == "logs" {
		message = &logscollector.ExportLogsServiceResponse{}
	} else {
		message = &metricscollector.ExportMetricsServiceResponse{}
	}
	// An empty 200 is full success (and is the protobuf encoding of an empty response).
	if len(data) == 0 {
		return nil
	}
	var err error
	mediaType := strings.TrimSpace(strings.Split(contentType, ";")[0])
	if h.config.Format == "otlp_protobuf" {
		if mediaType != "application/x-protobuf" {
			return &PermanentError{Code: "response_type"}
		}
		err = proto.Unmarshal(data, message)
	} else {
		if mediaType != "application/json" {
			return &PermanentError{Code: "response_type"}
		}
		err = (protojson.UnmarshalOptions{DiscardUnknown: true}).Unmarshal(data, message)
	}
	if err != nil {
		return &PermanentError{Code: "invalid_response"}
	}
	var rejected int64
	var partial bool
	switch value := message.(type) {
	case *logscollector.ExportLogsServiceResponse:
		partial = value.PartialSuccess != nil
		rejected = value.GetPartialSuccess().GetRejectedLogRecords()
	case *metricscollector.ExportMetricsServiceResponse:
		partial = value.PartialSuccess != nil
		rejected = value.GetPartialSuccess().GetRejectedDataPoints()
	}
	if rejected != 0 {
		return &PermanentError{Code: "partial_rejection", Rejected: rejected}
	}
	if partial {
		h.config.Logger.WarnContext(context.Background(), "OTLP receiver returned a warning", "signal", signal)
	}
	return nil
}
