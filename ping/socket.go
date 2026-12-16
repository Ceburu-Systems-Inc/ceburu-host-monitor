//go:build !windows

package ping

import (
	"context"
	"net"
	"os"
	"time"

	"golang.org/x/net/icmp"
	"golang.org/x/net/ipv4"
)

type socketSession struct {
	conn *icmp.PacketConn
	ip   net.IP
	raw  bool
	id   int
}

// openSocket prefers the unprivileged datagram socket (Linux needs the group in net.ipv4.ping_group_range)
// and falls back to a raw socket for processes that hold the privilege.
func openSocket(ip net.IP) (session, error) {
	raw := false
	conn, err := icmp.ListenPacket("udp4", "0.0.0.0")
	if err != nil {
		raw = true
		var rawErr error
		if conn, rawErr = icmp.ListenPacket("ip4:icmp", "0.0.0.0"); rawErr != nil {
			return nil, err
		}
	}
	return &socketSession{conn: conn, ip: ip, raw: raw, id: os.Getpid() & 0xffff}, nil
}

func (s *socketSession) close() { s.conn.Close() }

func (s *socketSession) probe(ctx context.Context, seq int, timeout time.Duration) (time.Duration, bool) {
	payload, err := (&icmp.Message{Type: ipv4.ICMPTypeEcho, Body: &icmp.Echo{ID: s.id, Seq: seq, Data: []byte("ceburu-host-monitor")}}).Marshal(nil)
	if err != nil {
		return 0, false
	}
	var destination net.Addr = &net.UDPAddr{IP: s.ip}
	if s.raw {
		destination = &net.IPAddr{IP: s.ip}
	}
	start := time.Now()
	deadline := start.Add(timeout)
	if d, ok := ctx.Deadline(); ok && d.Before(deadline) {
		deadline = d
	}
	if s.conn.SetDeadline(deadline) != nil {
		return 0, false
	}
	if _, err = s.conn.WriteTo(payload, destination); err != nil {
		return 0, false
	}
	buffer := make([]byte, 1500)
	for {
		n, peer, err := s.conn.ReadFrom(buffer)
		if err != nil {
			return 0, false
		}
		received := time.Since(start)
		if !s.ip.Equal(addressOf(peer)) {
			continue
		}
		message, err := icmp.ParseMessage(ipv4.ICMPTypeEchoReply.Protocol(), buffer[:n])
		if err != nil || message.Type != ipv4.ICMPTypeEchoReply {
			continue
		}
		// The kernel rewrites the identifier of datagram sockets, so only raw replies can be matched on it.
		if echo, ok := message.Body.(*icmp.Echo); ok && echo.Seq == seq && (!s.raw || echo.ID == s.id) {
			return received, true
		}
	}
}

func addressOf(a net.Addr) net.IP {
	switch v := a.(type) {
	case *net.UDPAddr:
		return v.IP
	case *net.IPAddr:
		return v.IP
	}
	return nil
}
