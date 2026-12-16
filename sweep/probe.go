// Package sweep finds devices in network ranges, tells whether each one answers (up or down) and
// logs in to the ones it can recognise so they become monitoring targets.
//
// Probing is anonymous TCP only: a connect that succeeds or is refused proves the host is alive, and
// what it says on its open ports is evidence for a guess. The guess is confirmed only by a real login.
package sweep

import (
	"bufio"
	"context"
	"crypto/tls"
	"errors"
	"net"
	"net/netip"
	"sort"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
)

// Host is what one probe saw.
type Host struct {
	IP      string
	Alive   bool
	RTT     time.Duration
	Open    []int
	Banners map[int]string
}

// ProbeFunc probes one address; tests replace it.
type ProbeFunc func(ctx context.Context, ip string, ports []int, timeout time.Duration) Host

// Probe connects to every port at once. An accepted connection or a refusal (the host's own reset)
// both prove the host is alive; only silence counts against it.
func Probe(ctx context.Context, ip string, ports []int, timeout time.Duration) Host {
	host := Host{IP: ip, Banners: map[int]string{}}
	var mu sync.Mutex
	var wg sync.WaitGroup
	for _, port := range ports {
		wg.Add(1)
		go func() {
			defer wg.Done()
			started := time.Now()
			conn, err := (&net.Dialer{Timeout: timeout}).DialContext(ctx, "tcp", net.JoinHostPort(ip, strconv.Itoa(port)))
			rtt := time.Since(started)
			switch {
			case err == nil:
				banner := readBanner(ctx, conn, ip, port, timeout)
				conn.Close()
				mu.Lock()
				host.Open = append(host.Open, port)
				if banner != "" {
					host.Banners[port] = banner
				}
				host.alive(rtt)
				mu.Unlock()
			case refused(err):
				mu.Lock()
				host.alive(rtt)
				mu.Unlock()
			}
		}()
	}
	wg.Wait()
	sort.Ints(host.Open)
	return host
}

func (h *Host) alive(rtt time.Duration) {
	if !h.Alive || rtt < h.RTT {
		h.RTT = rtt
	}
	h.Alive = true
}

// readBanner asks the service what it is. SSH speaks first; HTTP and TLS ports are asked politely.
// Nothing is sent that carries a credential, and a TLS certificate is read without being trusted.
func readBanner(ctx context.Context, conn net.Conn, ip string, port int, timeout time.Duration) string {
	if ctx.Err() != nil {
		return ""
	}
	deadline := time.Now().Add(timeout + time.Second)
	conn.SetDeadline(deadline)
	switch port {
	case 22, 2222, 22222:
		line, _ := bufio.NewReaderSize(conn, 512).ReadString('\n')
		return clean(line)
	case 80, 8080, 5985:
		return httpServer(conn, ip)
	case 443, 5986, 8443:
		secure := tls.Client(conn, &tls.Config{InsecureSkipVerify: true, ServerName: "", MinVersion: tls.VersionTLS12}) // #nosec G402 -- classification only, no secret is sent
		if secure.Handshake() != nil {
			return ""
		}
		subject := ""
		if certs := secure.ConnectionState().PeerCertificates; len(certs) > 0 {
			subject = "tls:" + certs[0].Subject.String()
		}
		if server := httpServer(secure, ip); server != "" {
			return clean(subject + " " + server)
		}
		return clean(subject)
	}
	return ""
}

func httpServer(conn net.Conn, ip string) string {
	if _, err := conn.Write([]byte("HEAD / HTTP/1.0\r\nHost: " + ip + "\r\nConnection: close\r\n\r\n")); err != nil {
		return ""
	}
	reader := bufio.NewReaderSize(conn, 4096)
	for range 40 {
		line, err := reader.ReadString('\n')
		if strings.HasPrefix(strings.ToLower(line), "server:") {
			return clean(line)
		}
		if err != nil || strings.TrimSpace(line) == "" {
			return ""
		}
	}
	return ""
}

// clean keeps a banner to printable ASCII and 200 bytes: it came from the network, so it is never
// trusted as anything but text.
func clean(s string) string {
	var out []byte
	for _, b := range []byte(strings.TrimSpace(s)) {
		if b >= 0x20 && b < 0x7f {
			out = append(out, b)
		}
		if len(out) == 200 {
			break
		}
	}
	return string(out)
}

// Expand lists every host address in the ranges, at most max. Network and broadcast addresses of
// prefixes shorter than /31 are skipped.
func Expand(ranges []string, max int) ([]string, error) {
	var out []string
	seen := map[string]bool{}
	add := func(a netip.Addr) error {
		if seen[a.String()] {
			return nil
		}
		if len(out) >= max {
			return errors.New("discovery ranges expand to more than max_hosts addresses")
		}
		seen[a.String()] = true
		out = append(out, a.String())
		return nil
	}
	for _, raw := range ranges {
		raw = strings.TrimSpace(raw)
		if a, err := netip.ParseAddr(raw); err == nil {
			if !a.Is4() {
				return nil, errors.New("only IPv4 ranges are supported: " + raw)
			}
			if err = add(a); err != nil {
				return nil, err
			}
			continue
		}
		prefix, err := netip.ParsePrefix(raw)
		if err != nil || !prefix.Addr().Is4() {
			return nil, errors.New("invalid IPv4 range " + strconv.Quote(raw))
		}
		prefix = prefix.Masked()
		count := uint64(1) << uint(32-prefix.Bits())
		first, last := uint64(0), count
		if prefix.Bits() < 31 { // skip network and broadcast
			first, last = 1, count-1
		}
		if uint64(len(out))+(last-first) > uint64(max) {
			return nil, errors.New("discovery ranges expand to more than max_hosts addresses")
		}
		a := prefix.Addr()
		for range first {
			a = a.Next()
		}
		for i := first; i < last; i++ {
			if err = add(a); err != nil {
				return nil, err
			}
			a = a.Next()
		}
	}
	return out, nil
}

// refused reports a connection reset by the host itself. Windows reports it as Winsock error 10061,
// which is not the value syscall.ECONNREFUSED holds there.
func refused(err error) bool {
	var errno syscall.Errno
	return errors.As(err, &errno) && (errno == syscall.ECONNREFUSED || errno == 10061)
}
