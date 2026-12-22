// Package sweep finds devices in network ranges, tells whether each one answers (up or down) and
// logs in to the ones it can recognise so they become monitoring targets.
//
// Probing is anonymous TCP only: a connect that succeeds or is refused proves the host is alive, and
// what it says on its open ports is evidence for a guess. The guess is confirmed only by a real login.
package sweep

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"encoding/xml"
	"errors"
	"io"
	"net"
	"net/http"
	"net/netip"
	"slices"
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
	// VSphere is the vSphere identity probe outcome when this probe asked, else "".
	VSphere string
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

// Outcomes of the vSphere identity probe. Only esxi and vcenter confirm a VMware product; endpoint
// is a vSphere API that did not say which.
const (
	vsphereESXi         = "esxi"
	vsphereVCenter      = "vcenter"
	vsphereEndpoint     = "endpoint"
	vsphereNone         = "none"
	vsphereUnreachable  = "unreachable"
	vsphereInconclusive = "inconclusive"
)

const (
	vsphereNegativeCache = 168 * time.Hour
	vsphereRetryAfter    = 60 * time.Minute
	vsphereMaxRetryAfter = 24 * time.Hour
	vsphereProbeTimeout  = 1500 * time.Millisecond
	vsphereProbeBytes    = 64 << 10
)

const retrieveServiceContent = `<?xml version="1.0" encoding="UTF-8"?><soapenv:Envelope xmlns:soapenv="http://schemas.xmlsoap.org/soap/envelope/" xmlns:xsd="http://www.w3.org/2001/XMLSchema" xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance"><soapenv:Body><RetrieveServiceContent xmlns="urn:vim25"><_this type="ServiceInstance">ServiceInstance</_this></RetrieveServiceContent></soapenv:Body></soapenv:Envelope>`

// vsphereDue says whether a device with 443 open should be asked again: a VMware verdict is
// rechecked every sweep, a negative one after a week, a failed probe after a doubling backoff.
func vsphereDue(e Entry, now time.Time) bool {
	switch e.VSphere {
	case "":
		return true
	case vsphereNone:
		return now.Sub(e.VSphereChecked) >= vsphereNegativeCache
	case vsphereUnreachable, vsphereInconclusive:
		wait := vsphereRetryAfter
		for i := 1; i < e.VSphereFailures && wait < vsphereMaxRetryAfter; i++ {
			wait *= 2
		}
		return now.Sub(e.VSphereChecked) >= min(wait, vsphereMaxRetryAfter)
	}
	return true
}

// probeVSphere asks https://ip/sdk who it is with the anonymous RetrieveServiceContent call. No
// credential is sent and the certificate is read without being trusted.
func probeVSphere(ctx context.Context, ip string) string {
	ctx, cancel := context.WithTimeout(ctx, 2*vsphereProbeTimeout)
	defer cancel()
	client := &http.Client{
		Timeout:       vsphereProbeTimeout,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		Transport: &http.Transport{Proxy: nil, DialContext: (&net.Dialer{Timeout: vsphereProbeTimeout}).DialContext,
			TLSClientConfig: &tls.Config{InsecureSkipVerify: true, MinVersion: tls.VersionTLS12}}, // #nosec G402 -- classification only, no secret is sent
	}
	defer client.CloseIdleConnections()
	base := "https://" + net.JoinHostPort(ip, "443") + "/sdk"
	status, body, err := probeRequest(ctx, client, http.MethodPost, base, retrieveServiceContent)
	if err != nil {
		return vsphereUnreachable
	}
	if verdict, ok := aboutVerdict(body); ok {
		return verdict
	}
	lower := strings.ToLower(string(body))
	ambiguous := strings.Contains(lower, "urn:vim25") || strings.Contains(lower, "envelope")
	refused := !ambiguous && (status == 401 || status == 403 || status == 407)
	if !ambiguous && !refused && (status >= 200 && status < 300 || slices.Contains([]int{400, 404, 405, 406, 410, 411, 413, 414, 415, 501}, status)) {
		return vsphereNone
	}
	manifestStatus, manifest, err := probeRequest(ctx, client, http.MethodGet, base+"/vimServiceVersions.xml", "")
	if err == nil && manifestStatus == 200 && strings.Contains(strings.ToLower(string(manifest)), "urn:vim25") {
		return vsphereEndpoint
	}
	absent := err == nil && (manifestStatus >= 200 && manifestStatus < 300 || slices.Contains([]int{400, 404, 405, 410}, manifestStatus))
	if !refused && !strings.Contains(lower, "vim") && status >= 300 && status < 400 && absent {
		return vsphereNone
	}
	return vsphereInconclusive
}

func probeRequest(ctx context.Context, client *http.Client, method, url, body string) (int, []byte, error) {
	req, err := http.NewRequestWithContext(ctx, method, url, strings.NewReader(body))
	if err != nil {
		return 0, nil, err
	}
	req.Header.Set("User-Agent", "ceburu-discovery")
	if method == http.MethodPost {
		req.Header.Set("Content-Type", "text/xml; charset=utf-8")
		req.Header.Set("SOAPAction", "urn:vim25")
	}
	resp, err := client.Do(req)
	if err != nil {
		return 0, nil, err
	}
	defer resp.Body.Close()
	data, _ := io.ReadAll(io.LimitReader(resp.Body, vsphereProbeBytes))
	return resp.StatusCode, data, nil
}

// aboutVerdict reads ServiceContent.about: a HostAgent with an ESX product line is ESXi, a
// VirtualCenter or vpx product line is vCenter.
func aboutVerdict(body []byte) (string, bool) {
	var envelope struct {
		About struct {
			APIType     string `xml:"apiType"`
			ProductLine string `xml:"productLineId"`
		} `xml:"Body>RetrieveServiceContentResponse>returnval>about"`
	}
	if !bytes.Contains(body, []byte("<about")) && !bytes.Contains(body, []byte(":about")) || xml.Unmarshal(body, &envelope) != nil {
		return "", false
	}
	apiType, line := strings.ToLower(envelope.About.APIType), strings.ToLower(envelope.About.ProductLine)
	switch {
	case apiType == "" && line == "":
		return "", false
	case apiType == "hostagent" && (strings.HasPrefix(line, "embeddedesx") || line == "esx"):
		return vsphereESXi, true
	case apiType == "virtualcenter" || strings.HasPrefix(line, "vpx"):
		return vsphereVCenter, true
	}
	return vsphereEndpoint, true
}
