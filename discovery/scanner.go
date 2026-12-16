// Package discovery adapts the separately installed CeburuAI Device Scanner.
// Network observations are evidence, never authenticated device identity proof.
package discovery

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"strings"
	"time"

	hostmonitor "github.com/Ceburu-Systems-Inc/ceburu-host-monitor"
	"github.com/Ceburu-Systems-Inc/ceburu-host-monitor/asset"
	"github.com/Ceburu-Systems-Inc/ceburu-host-monitor/transport"
)

var ErrLimit = errors.New("discovery limit exceeded")

type Device struct {
	IP            string            `json:"ip"`
	MAC           string            `json:"mac"`
	MACVendor     string            `json:"mac_vendor"`
	MACScope      string            `json:"mac_scope,omitempty"`
	Hostname      string            `json:"hostname"`
	DNSName       string            `json:"dns_name"`
	DNSUnverified bool              `json:"dns_unverified,omitempty"`
	NetBIOSName   string            `json:"netbios_name"`
	NetBIOSDomain string            `json:"netbios_domain"`
	NetBIOSUser   string            `json:"netbios_user,omitempty"`
	OSGuess       string            `json:"os_guess"`
	OSSource      string            `json:"os_source"`
	DeviceType    string            `json:"device_type"`
	Confidence    int               `json:"device_type_confidence"`
	OpenPorts     []int             `json:"open_ports"`
	Services      map[string]string `json:"services"`
	Banners       map[string]string `json:"banners"`
	UPnP          json.RawMessage   `json:"upnp_info,omitempty"`
	MDNS          json.RawMessage   `json:"mdns_info,omitempty"`
	HTTPTitles    map[string]string `json:"http_titles"`
	TLS           map[string]string `json:"tls,omitempty"`
	TTL           int               `json:"ttl"`
	RTTms         *int64            `json:"rtt_ms,omitempty"`
	ScanDuration  int64             `json:"scan_duration_ms"`
	LastSeen      time.Time         `json:"last_seen"`
	// These optional extensions are absent from today's scanner schema.
	DeviceID     string `json:"device_id,omitempty"`
	Manufacturer string `json:"manufacturer,omitempty"`
	SerialNumber string `json:"serial_number,omitempty"`
	// TrustedID is set by an authenticated caller, never decoded from scanner JSON.
	TrustedID  string            `json:"-"`
	TrustedIDs map[string]string `json:"-"`
}

type Diagnostic struct {
	Code    string `json:"code"`
	Message string `json:"message"`
}
type Observation struct {
	Class    asset.Class     `json:"class"`
	ID       string          `json:"observation_id"`
	Device   Device          `json:"device"`
	Raw      json.RawMessage `json:"raw"`
	Identity Identity        `json:"identity"`
}
type ScanResult struct {
	Devices     []Observation `json:"devices"`
	Diagnostics []Diagnostic  `json:"diagnostics,omitempty"`
	Partial     bool          `json:"partial"`
}

// ScanConfig exposes actual scanner flags; output is always bounded stdout NDJSON.
type ScanConfig struct {
	Targets         []string
	Ports           []int
	Concurrency     int
	PortConcurrency int
	ProbeTimeout    time.Duration
	PortTimeout     time.Duration
	HostTimeout     time.Duration
	Timeout         time.Duration
	DiscoveryWindow time.Duration
	ScanAll         bool
	ExecutionTarget hostmonitor.Target
	Namespace       string
	MaxTargets      int
	MaxRecords      int
	MaxOutputBytes  int
}

func (c ScanConfig) defaults() ScanConfig {
	if c.Concurrency == 0 {
		c.Concurrency = 50
	}
	if c.PortConcurrency == 0 {
		c.PortConcurrency = 16
	}
	if c.ProbeTimeout == 0 {
		c.ProbeTimeout = 800 * time.Millisecond
	}
	if c.PortTimeout == 0 {
		c.PortTimeout = 400 * time.Millisecond
	}
	if c.HostTimeout == 0 {
		c.HostTimeout = 20 * time.Second
	}
	if c.Timeout == 0 {
		c.Timeout = 2 * time.Minute
	}
	if c.DiscoveryWindow == 0 {
		c.DiscoveryWindow = 3 * time.Second
	}
	if c.MaxTargets == 0 {
		c.MaxTargets = 4096
	}
	if c.MaxRecords == 0 {
		c.MaxRecords = c.MaxTargets
	}
	if c.MaxOutputBytes == 0 {
		c.MaxOutputBytes = 4 << 20
	}
	if c.ExecutionTarget.Transport == "" {
		c.ExecutionTarget.Transport = "local"
	}
	if c.ExecutionTarget.OS == "" {
		c.ExecutionTarget.OS = "windows"
	}
	if c.ExecutionTarget.ID == "" {
		c.ExecutionTarget.ID = "device-scanner"
	}
	return c
}

func (c ScanConfig) command(binary string) (transport.Command, error) {
	c = c.defaults()
	if binary == "" || strings.HasPrefix(binary, "-") || strings.ContainsAny(binary, "\x00\r\n") {
		return transport.Command{}, errors.New("configure a scanner executable path")
	}
	if len(c.Targets) == 0 || len(c.Targets) > 4096 || c.MaxTargets < 1 || c.MaxTargets > 65536 || c.MaxRecords < 1 || c.MaxRecords > 65536 || c.MaxOutputBytes < 1024 || c.MaxOutputBytes > 64<<20 {
		return transport.Command{}, errors.New("invalid discovery target/record/output limits")
	}
	if c.Concurrency < 1 || c.Concurrency > 256 || c.PortConcurrency < 1 || c.PortConcurrency > 128 || len(c.Ports) > 1024 {
		return transport.Command{}, errors.New("invalid discovery concurrency/port count")
	}
	if c.ExecutionTarget.OS != "windows" {
		return transport.Command{}, errors.New("existing scanner requires Windows for ICMP/ARP")
	}
	for _, duration := range []time.Duration{c.ProbeTimeout, c.PortTimeout, c.HostTimeout, c.Timeout, c.DiscoveryWindow} {
		if duration <= 0 || duration > time.Hour {
			return transport.Command{}, errors.New("scanner durations must be positive and at most one hour")
		}
	}
	if c.ProbeTimeout > time.Minute || c.PortTimeout > time.Minute || c.DiscoveryWindow > time.Minute {
		return transport.Command{}, errors.New("probe/listen duration exceeds one minute")
	}
	targets := make([]string, 0, len(c.Targets))
	var count uint64
	for _, raw := range c.Targets {
		raw = strings.TrimSpace(raw)
		if address, err := netip.ParseAddr(raw); err == nil && address.Is4() {
			targets = append(targets, address.String())
			count++
		} else {
			prefix, e := netip.ParsePrefix(raw)
			if e != nil || !prefix.Addr().Is4() {
				return transport.Command{}, fmt.Errorf("invalid IPv4 target %q", raw)
			}
			size := uint64(1) << uint(32-prefix.Bits())
			if prefix.Bits() < 31 {
				size -= 2
			}
			count += size
			targets = append(targets, prefix.Masked().String())
		}
		if count > uint64(c.MaxTargets) {
			return transport.Command{}, fmt.Errorf("%w: target expansion exceeds %d", ErrLimit, c.MaxTargets)
		}
	}
	args := []string{"-subnet", strings.Join(targets, ","), "-output", "json", "-quiet", "-concurrency", fmt.Sprint(c.Concurrency), "-port-concurrency", fmt.Sprint(c.PortConcurrency), "-probe-timeout", c.ProbeTimeout.String(), "-port-timeout", c.PortTimeout.String(), "-host-timeout", c.HostTimeout.String(), "-timeout", c.Timeout.String(), "-discovery-window", c.DiscoveryWindow.String()}
	if len(c.Ports) > 0 {
		ports := make([]string, 0, len(c.Ports))
		seen := map[int]bool{}
		for _, port := range c.Ports {
			if port < 1 || port > 65535 || seen[port] {
				return transport.Command{}, errors.New("ports must be distinct integers in 1..65535")
			}
			seen[port] = true
			ports = append(ports, fmt.Sprint(port))
		}
		args = append(args, "-ports", strings.Join(ports, ","))
	}
	if c.ScanAll {
		args = append(args, "-scan-all")
	}
	if len(strings.Join(args, " ")) > 24000 {
		return transport.Command{}, fmt.Errorf("%w: scanner argument bytes", ErrLimit)
	}
	return transport.Command{Program: binary, Args: args}, nil
}

type Scanner struct {
	Binary   string
	Executor transport.Executor
	Registry *Registry
}

func (s Scanner) Scan(ctx context.Context, config ScanConfig) (ScanResult, error) {
	config = config.defaults()
	command, err := config.command(s.Binary)
	if err != nil {
		return ScanResult{}, err
	}
	if s.Executor == nil {
		return ScanResult{}, errors.New("scanner requires a transport executor")
	}
	if err = ctx.Err(); err != nil {
		return ScanResult{Partial: true}, err
	}
	if s.Registry != nil && !validScope(config.Namespace) {
		return ScanResult{}, errors.New("a site namespace is required for identity resolution")
	}
	// -timeout is the scanner's own scan budget; leave it time to flush results and exit.
	runCtx, cancel := context.WithTimeout(ctx, config.Timeout+min(config.Timeout/4, 15*time.Second))
	defer cancel()
	data, runErr := s.Executor.Run(runCtx, config.ExecutionTarget, command, config.MaxOutputBytes)
	if errors.Is(runErr, transport.ErrOutputLimit) {
		runErr = errors.Join(runErr, ErrLimit)
	}
	result, parseErr := ParseNDJSON(data, config.MaxRecords, config.MaxOutputBytes)
	// The old binary emits no completion marker or per-probe failures, even at exit 0.
	result.Partial = true
	result.Diagnostics = append(result.Diagnostics, Diagnostic{"observations_only", "Scanner observations cannot attest complete coverage; missing devices are not removals."})
	var scopeErr error
	outOfScope := 0
	for _, observation := range result.Devices {
		if !inScope(observation.Device.IP, config.Targets) {
			outOfScope++
		}
	}
	if outOfScope > 0 {
		scopeErr = fmt.Errorf("scanner returned %d out-of-scope observations", outOfScope)
	}
	if runErr != nil {
		result.Diagnostics = append(result.Diagnostics, Diagnostic{"execution_error", runErr.Error()})
	}
	if runCtx.Err() != nil {
		runErr = errors.Join(runErr, runCtx.Err())
	}
	if s.Registry != nil && parseErr == nil && scopeErr == nil {
		devices := make([]Device, len(result.Devices))
		for i, o := range result.Devices {
			devices[i] = o.Device
		}
		identities, identityErr := s.Registry.ResolveBatch(config.Namespace, devices)
		for i, id := range identities {
			result.Devices[i].Identity = id
		}
		if identityErr != nil {
			result.Diagnostics = append(result.Diagnostics, Diagnostic{"identity_ambiguity", identityErr.Error()})
			runErr = errors.Join(runErr, identityErr)
		}
	}
	return result, errors.Join(runErr, parseErr, scopeErr)
}

func inScope(raw string, targets []string) bool {
	address, e := netip.ParseAddr(raw)
	if e != nil {
		return false
	}
	for _, target := range targets {
		target = strings.TrimSpace(target)
		if a, e := netip.ParseAddr(target); e == nil && a == address {
			return true
		}
		if p, e := netip.ParsePrefix(target); e == nil && p.Contains(address) {
			return true
		}
	}
	return false
}

// ParseNDJSON preserves complete rows before an error and never silently drops caps.
func ParseNDJSON(data []byte, maxRecords, maxBytes int) (ScanResult, error) {
	result := ScanResult{Devices: []Observation{}}
	if maxRecords < 1 || maxBytes < 1 {
		return result, errors.New("positive parse limits required")
	}
	var limitErr error
	if len(data) > maxBytes {
		data = data[:maxBytes]
		limitErr = fmt.Errorf("%w: output bytes", ErrLimit)
		if last := bytes.LastIndexByte(data, '\n'); last >= 0 {
			data = data[:last+1]
		} else {
			data = nil
		}
	}
	reader := bufio.NewScanner(bytes.NewReader(data))
	reader.Buffer(make([]byte, 4096), maxBytes+1)
	seen := map[string]bool{}
	line := 0
	for reader.Scan() {
		line++
		raw := bytes.TrimSpace(reader.Bytes())
		if len(raw) == 0 {
			continue
		}
		if bytes.HasPrefix(raw, []byte("[!]")) || bytes.HasPrefix(raw, []byte("[*]")) || bytes.HasPrefix(raw, []byte("error:")) {
			if len(result.Diagnostics) >= 1024 {
				result.Partial = true
				return result, fmt.Errorf("%w: diagnostic records", ErrLimit)
			}
			result.Diagnostics = append(result.Diagnostics, Diagnostic{"scanner_diagnostic", string(raw)})
			result.Partial = true
			continue
		}
		var device Device
		if err := json.Unmarshal(raw, &device); err != nil {
			result.Partial = true
			return result, errors.Join(limitErr, fmt.Errorf("scanner NDJSON line %d: %w", line, err))
		}
		if device.IP == "" {
			if len(result.Diagnostics) >= 1024 {
				result.Partial = true
				return result, fmt.Errorf("%w: diagnostic records", ErrLimit)
			}
			result.Partial = true
			result.Diagnostics = append(result.Diagnostics, Diagnostic{"scanner_diagnostic", string(raw)})
			continue
		}
		address, e := netip.ParseAddr(device.IP)
		if e != nil || !address.Is4() {
			result.Partial = true
			return result, fmt.Errorf("invalid scanner IPv4 at line %d", line)
		}
		device.IP = address.String()
		if seen[device.IP] {
			result.Partial = true
			return result, fmt.Errorf("duplicate scanner observation for %s", device.IP)
		}
		seen[device.IP] = true
		for _, port := range device.OpenPorts {
			if port < 1 || port > 65535 {
				result.Partial = true
				return result, fmt.Errorf("invalid scanner port at line %d", line)
			}
		}
		if len(result.Devices) >= maxRecords {
			result.Partial = true
			return result, fmt.Errorf("%w: device records", ErrLimit)
		}
		observationID, idErr := randomID()
		if idErr != nil {
			result.Partial = true
			return result, fmt.Errorf("allocate observation ID: %w", idErr)
		}
		result.Devices = append(result.Devices, Observation{ID: observationID, Class: asset.Normalize(device.DeviceType), Device: device, Raw: append(json.RawMessage(nil), raw...), Identity: Identity{ProvidedID: device.DeviceID, Status: "unresolved"}})
	}
	if err := reader.Err(); err != nil {
		result.Partial = true
		return result, errors.Join(limitErr, err)
	}
	if limitErr != nil {
		result.Partial = true
	}
	return result, limitErr
}
