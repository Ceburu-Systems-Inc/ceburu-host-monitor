//go:build !windows && !linux

package ping

import "net"

func openSession(ip net.IP) (session, error) { return openSocket(ip) }
