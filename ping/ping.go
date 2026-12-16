// Package ping measures reachability of a target address with ICMP echo. It needs no credentials and
// no privilege beyond what the platform grants an ordinary process (an unprivileged ICMP socket on
// Linux and macOS, IcmpSendEcho on Windows).
package ping

import (
	"context"
	"errors"
	"math"
	"net"
	"time"

	hostmonitor "github.com/Ceburu-Systems-Inc/ceburu-host-monitor"
)

// The probe shape of the C++ agent's default ping monitoring.
const (
	probes   = 4
	timeout  = time.Second
	interval = 100 * time.Millisecond
)

type session interface {
	// probe sends one echo and reports its round trip, or false when no reply came before the timeout.
	probe(ctx context.Context, seq int, timeout time.Duration) (time.Duration, bool)
	close()
}

type Collector struct {
	open func(ip net.IP) (session, error)
}

func New() *Collector { return &Collector{open: openSession} }

func invalid(message string) error {
	return &hostmonitor.CollectionError{Code: "invalid_configuration", Message: message}
}

// resolve returns the IPv4 address to probe. Broadcast, multicast and the unspecified address are
// refused: pinging them would reach hosts the operator never named.
func resolve(ctx context.Context, address string) (net.IP, error) {
	if address == "" {
		return nil, invalid("A ping target needs an address.")
	}
	ip := net.ParseIP(address)
	if ip == nil {
		ips, err := net.DefaultResolver.LookupIP(ctx, "ip4", address)
		if err != nil || len(ips) == 0 {
			return nil, &hostmonitor.CollectionError{Code: "dns_failed", Message: "The ping target name did not resolve to an IPv4 address.", Cause: err}
		}
		ip = ips[0]
	}
	v4 := ip.To4()
	if v4 == nil {
		return nil, invalid("Ping supports IPv4 addresses only.")
	}
	if v4.IsUnspecified() || v4.IsMulticast() || v4.Equal(net.IPv4bcast) {
		return nil, invalid("The ping target must be a unicast address.")
	}
	return v4, nil
}

func (c *Collector) Collect(ctx context.Context, req hostmonitor.Request) (hostmonitor.Result, error) {
	if req.Group != hostmonitor.Ping {
		return hostmonitor.Result{}, errors.New("ping supports only the ping group")
	}
	if req.MaxRecords < 1 {
		return hostmonitor.Result{}, errors.New("record limit required")
	}
	ip, err := resolve(ctx, req.Target.Address)
	if err != nil {
		return hostmonitor.Result{}, err
	}
	s, err := c.open(ip)
	if err != nil {
		return hostmonitor.Result{}, &hostmonitor.CollectionError{Code: "dependency_missing", Message: "ICMP echo is not available to this process.", Cause: err}
	}
	defer s.close()
	var rtts []float64
	for i := 0; i < probes; i++ {
		if i > 0 {
			select {
			case <-time.After(interval):
			case <-ctx.Done():
				return hostmonitor.Result{}, ctx.Err()
			}
		}
		if ctx.Err() != nil {
			return hostmonitor.Result{}, ctx.Err()
		}
		if rtt, ok := s.probe(ctx, i+1, timeout); ok {
			rtts = append(rtts, float64(rtt)/float64(time.Millisecond))
		}
	}
	return hostmonitor.Result{Records: []hostmonitor.Record{summarize(ip, rtts)}}, nil
}

// summarize turns the replies of one probe round into the figures the backend reads. Jitter is the
// population standard deviation of the round trips, as the C++ agent computed it; a round with no
// reply reports 100% loss and zero latency and jitter.
func summarize(ip net.IP, rtts []float64) hostmonitor.Record {
	var mean, variance float64
	for _, v := range rtts {
		mean += v
	}
	if len(rtts) > 0 {
		mean /= float64(len(rtts))
	}
	if len(rtts) > 1 {
		for _, v := range rtts {
			variance += (v - mean) * (v - mean)
		}
		variance /= float64(len(rtts))
	}
	up := 0.0
	if len(rtts) > 0 {
		up = 1
	}
	gauge := func(v float64, unit string) hostmonitor.Metric {
		return hostmonitor.Metric{Value: v, Unit: unit, Type: "gauge"}
	}
	return hostmonitor.Record{ID: "ping", Attributes: map[string]any{"address": ip.String()}, Metrics: map[string]hostmonitor.Metric{
		"up":               gauge(up, "1"),
		"latency_ms":       gauge(mean, "ms"),
		"jitter_ms":        gauge(math.Sqrt(variance), "ms"),
		"packet_loss":      gauge(float64(probes-len(rtts))*100/probes, "%"),
		"packets_sent":     gauge(probes, "{packet}"),
		"packets_received": gauge(float64(len(rtts)), "{packet}"),
	}}
}
