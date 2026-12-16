//go:build windows

package ping

import (
	"context"
	"encoding/binary"
	"errors"
	"net"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

var (
	iphlpapi        = windows.NewLazySystemDLL("iphlpapi.dll")
	icmpCreateFile  = iphlpapi.NewProc("IcmpCreateFile")
	icmpCloseHandle = iphlpapi.NewProc("IcmpCloseHandle")
	icmpSendEcho    = iphlpapi.NewProc("IcmpSendEcho")
)

const ipSuccess = 0

type windowsSession struct {
	handle  uintptr
	address uint32
}

// IcmpSendEcho needs no administrator rights, unlike a raw socket.
func openSession(ip net.IP) (session, error) {
	v4 := ip.To4()
	if v4 == nil {
		return nil, errors.New("IPv4 address required")
	}
	handle, _, err := icmpCreateFile.Call()
	if handle == 0 || handle == ^uintptr(0) {
		return nil, err
	}
	return &windowsSession{handle: handle, address: binary.LittleEndian.Uint32(v4)}, nil
}

func (w *windowsSession) close() { icmpCloseHandle.Call(w.handle) }

func (w *windowsSession) probe(_ context.Context, _ int, timeout time.Duration) (time.Duration, bool) {
	payload := []byte("ceburu-host-monitor")
	// ICMP_ECHO_REPLY is at most 40 bytes, and the call needs room for the echoed payload and an 8-byte ICMP error.
	reply := make([]byte, 40+len(payload)+8+64)
	replies, _, _ := icmpSendEcho.Call(w.handle, uintptr(w.address), uintptr(unsafe.Pointer(&payload[0])), uintptr(len(payload)), 0, uintptr(unsafe.Pointer(&reply[0])), uintptr(len(reply)), uintptr(timeout/time.Millisecond))
	if replies == 0 {
		return 0, false
	}
	// ICMP_ECHO_REPLY begins Address, Status, RoundTripTime, each 32 bits.
	if binary.LittleEndian.Uint32(reply[4:]) != ipSuccess {
		return 0, false
	}
	return time.Duration(binary.LittleEndian.Uint32(reply[8:])) * time.Millisecond, true
}
