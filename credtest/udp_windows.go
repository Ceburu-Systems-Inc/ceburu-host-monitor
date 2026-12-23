//go:build windows

package credtest

import (
	"net"
	"syscall"
	"unsafe"
)

// reportPortUnreachable re-enables WSAECONNRESET, which Go turns off for UDP.
func reportPortUnreachable(c *net.UDPConn) {
	raw, err := c.SyscallConn()
	if err != nil {
		return
	}
	raw.Control(func(fd uintptr) {
		flag, ret := uint32(1), uint32(0)
		syscall.WSAIoctl(syscall.Handle(fd), syscall.SIO_UDP_CONNRESET, (*byte)(unsafe.Pointer(&flag)), uint32(unsafe.Sizeof(flag)), nil, 0, &ret, nil, 0)
	})
}
