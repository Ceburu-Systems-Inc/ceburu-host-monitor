//go:build linux

package ping

import "net"

// Without the privilege for an ICMP socket the system ping, which is normally installed with it, still works.
func openSession(ip net.IP) (session, error) {
	if s, err := openSocket(ip); err == nil {
		return s, nil
	}
	return openExec(ip)
}
