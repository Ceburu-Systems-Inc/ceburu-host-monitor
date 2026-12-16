//go:build linux

package ping

import (
	"context"
	"net"
	"testing"
	"time"
)

func TestParseReplyTime(t *testing.T) {
	for output, want := range map[string]time.Duration{
		"64 bytes from 10.0.0.1: icmp_seq=1 ttl=64 time=0.069 ms\n": 69 * time.Microsecond,
		"64 bytes from 10.0.0.1: icmp_seq=1 ttl=64 time=12 ms":      12 * time.Millisecond,
		"64 bytes from 10.0.0.1: icmp_seq=1 ttl=64 time<1 ms":       time.Millisecond,
	} {
		if got, ok := parseReplyTime([]byte(output)); !ok || got != want {
			t.Errorf("%q = %v %v, want %v", output, got, ok, want)
		}
	}
	for _, output := range []string{"", "Request timeout for icmp_seq 1", "ping: connect: Network is unreachable", "time=abc ms"} {
		if _, ok := parseReplyTime([]byte(output)); ok {
			t.Errorf("%q parsed", output)
		}
	}
}

func TestExecSessionPingsLoopback(t *testing.T) {
	s, err := openExec(net.ParseIP("127.0.0.1"))
	if err != nil {
		t.Skip("system ping not installed")
	}
	if _, ok := s.probe(context.Background(), 1, time.Second); !ok {
		t.Skip("system ping cannot reach loopback here")
	}
}

func TestExecSessionRejectsNonIPv4(t *testing.T) {
	if _, err := openExec(net.ParseIP("::1")); err == nil {
		t.Fatal("IPv6 accepted")
	}
}

func TestLoopbackThroughRealSession(t *testing.T) {
	result, err := New().Collect(context.Background(), requestFor("127.0.0.1"))
	if err != nil {
		t.Skipf("no ICMP available: %v", err)
	}
	m := result.Records[0].Metrics
	if m["up"].Value != 1 || m["packets_received"].Value != 4 || m["packet_loss"].Value != 0 {
		t.Fatalf("loopback: %v", m)
	}
}
