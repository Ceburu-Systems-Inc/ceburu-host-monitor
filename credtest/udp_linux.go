//go:build linux

package credtest

import (
	"net"

	"golang.org/x/sys/unix"
)

// reportPortUnreachable makes a closed port fail the next read (IP_RECVERR).
func reportPortUnreachable(c *net.UDPConn) {
	raw, err := c.SyscallConn()
	if err != nil {
		return
	}
	raw.Control(func(fd uintptr) {
		_ = unix.SetsockoptInt(int(fd), unix.IPPROTO_IP, unix.IP_RECVERR, 1)
		_ = unix.SetsockoptInt(int(fd), unix.IPPROTO_IPV6, unix.IPV6_RECVERR, 1)
	})
}
