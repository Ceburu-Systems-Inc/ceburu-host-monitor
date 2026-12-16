package ping

import (
	"context"
	"errors"
	"math"
	"net"
	"testing"
	"time"

	hostmonitor "github.com/Ceburu-Systems-Inc/ceburu-host-monitor"
)

type scripted struct {
	replies []time.Duration // zero means no reply
	seen    []int
	closed  bool
}

func (s *scripted) probe(_ context.Context, seq int, _ time.Duration) (time.Duration, bool) {
	s.seen = append(s.seen, seq)
	d := s.replies[seq-1]
	return d, d > 0
}
func (s *scripted) close() { s.closed = true }

func collect(t *testing.T, address string, s *scripted) (hostmonitor.Result, error) {
	t.Helper()
	c := &Collector{open: func(net.IP) (session, error) { return s, nil }}
	return c.Collect(context.Background(), hostmonitor.Request{Target: hostmonitor.Target{Address: address}, Group: hostmonitor.Ping, MaxRecords: 4})
}

func TestSummaryOfPartialLoss(t *testing.T) {
	s := &scripted{replies: []time.Duration{2 * time.Millisecond, 0, 4 * time.Millisecond, 6 * time.Millisecond}}
	result, err := collect(t, "192.0.2.10", s)
	if err != nil || len(result.Records) != 1 || !s.closed {
		t.Fatalf("%v %+v closed=%v", err, result, s.closed)
	}
	m := result.Records[0].Metrics
	want := map[string]float64{"up": 1, "latency_ms": 4, "jitter_ms": math.Sqrt(8.0 / 3), "packet_loss": 25, "packets_sent": 4, "packets_received": 3}
	for name, value := range want {
		if math.Abs(m[name].Value-value) > 1e-9 {
			t.Errorf("%s = %v, want %v", name, m[name].Value, value)
		}
	}
	if len(s.seen) != 4 || s.seen[3] != 4 {
		t.Fatalf("sequence numbers: %v", s.seen)
	}
}

func TestUnreachableReportsDownNotError(t *testing.T) {
	result, err := collect(t, "192.0.2.10", &scripted{replies: make([]time.Duration, 4)})
	if err != nil {
		t.Fatal(err)
	}
	m := result.Records[0].Metrics
	if m["up"].Value != 0 || m["packet_loss"].Value != 100 || m["latency_ms"].Value != 0 || m["jitter_ms"].Value != 0 || m["packets_received"].Value != 0 {
		t.Fatalf("down device: %v", m)
	}
}

func TestAddressValidation(t *testing.T) {
	for _, address := range []string{"", "0.0.0.0", "255.255.255.255", "224.0.0.1", "::1", "2001:db8::1", "-c 100 10.0.0.1"} {
		if _, err := collect(t, address, &scripted{}); err == nil {
			t.Errorf("%q accepted", address)
		}
	}
	ip, err := resolve(context.Background(), "10.1.2.3")
	if err != nil || ip.String() != "10.1.2.3" || len(ip) != 4 {
		t.Fatalf("%v %v", ip, err)
	}
}

func TestOpenFailureIsDependencyError(t *testing.T) {
	c := &Collector{open: func(net.IP) (session, error) { return nil, errors.New("denied") }}
	_, err := c.Collect(context.Background(), hostmonitor.Request{Target: hostmonitor.Target{Address: "192.0.2.1"}, Group: hostmonitor.Ping, MaxRecords: 1})
	var ce *hostmonitor.CollectionError
	if !errors.As(err, &ce) || ce.Code != "dependency_missing" {
		t.Fatalf("%v", err)
	}
}

func TestCancelledContextStopsProbing(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	c := &Collector{open: func(net.IP) (session, error) { return &scripted{replies: make([]time.Duration, 4)}, nil }}
	if _, err := c.Collect(ctx, hostmonitor.Request{Target: hostmonitor.Target{Address: "192.0.2.1"}, Group: hostmonitor.Ping, MaxRecords: 1}); !errors.Is(err, context.Canceled) {
		t.Fatalf("%v", err)
	}
}

func TestWrongGroupRejected(t *testing.T) {
	if _, err := New().Collect(context.Background(), hostmonitor.Request{Group: hostmonitor.System, MaxRecords: 1}); err == nil {
		t.Fatal("system group accepted")
	}
}

func requestFor(address string) hostmonitor.Request {
	return hostmonitor.Request{Target: hostmonitor.Target{Address: address}, Group: hostmonitor.Ping, MaxRecords: 1}
}
