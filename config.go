package hostmonitor

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"net"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/Ceburu-Systems-Inc/ceburu-host-monitor/asset"
	"github.com/Ceburu-Systems-Inc/ceburu-host-monitor/internal/configdoc"
)

type Duration time.Duration

func (d Duration) MarshalJSON() ([]byte, error) { return json.Marshal(time.Duration(d).String()) }
func (d *Duration) UnmarshalJSON(b []byte) error {
	var s string
	if e := json.Unmarshal(b, &s); e != nil {
		return errors.New("duration must be a string such as 30s")
	}
	v, e := time.ParseDuration(s)
	if e != nil || v <= 0 {
		return errors.New("duration must be positive")
	}
	*d = Duration(v)
	return nil
}

type Schedule struct {
	Interval    Duration `json:"interval"`
	Timeout     Duration `json:"timeout"`
	ChangesOnly bool     `json:"changes_only"`
}

// Schedules decodes into existing entries, so `system: {interval: 60s}` keeps the default timeout
// and changes_only instead of zeroing them.
type Schedules map[Group]Schedule

func (s *Schedules) UnmarshalJSON(b []byte) error {
	var raw map[Group]json.RawMessage
	if err := json.Unmarshal(b, &raw); err != nil {
		return err
	}
	if *s == nil {
		*s = Schedules{}
	}
	for g, value := range raw {
		entry := (*s)[g]
		d := json.NewDecoder(bytes.NewReader(value))
		d.DisallowUnknownFields()
		if err := d.Decode(&entry); err != nil {
			return fmt.Errorf("schedule %q: %w", g, err)
		}
		(*s)[g] = entry
	}
	return nil
}

type Limits struct {
	Workers         int            `json:"workers"`
	ProtocolWorkers map[string]int `json:"protocol_workers"`
	MaxTargets      int            `json:"max_targets"`
	MaxTasks        int            `json:"max_tasks"`
	MaxRecords      int            `json:"max_records"`
	MaxOutputBytes  int            `json:"max_output_bytes"`
	MaxBatchBytes   int            `json:"max_batch_bytes"`
	MaxStateEntries int            `json:"max_state_entries"`
	MaxStateBytes   int64          `json:"max_state_bytes"`
	MaxHeapBytes    uint64         `json:"max_heap_bytes"`
	ShutdownTimeout Duration       `json:"shutdown_timeout"`
}

type Config struct {
	DisabledGroups []Group `json:"disabled_groups,omitempty"`
	// ExcludeDevices keeps devices out of monitoring; see exclude.go for the entry forms.
	ExcludeDevices    []string        `json:"exclude_devices,omitempty"`
	Output            OutputConfig    `json:"output"`
	CollectorID       string          `json:"collector_id"`
	Credentials       CredentialPools `json:"credentials"`
	WinRM             WinRMConfig     `json:"winrm"`
	VSphere           VSphereConfig   `json:"vsphere"`
	Targets           []Target        `json:"targets"`
	Schedules         Schedules       `json:"schedules"`
	Limits            Limits          `json:"limits"`
	StatePath         string          `json:"state_path,omitempty"`
	StateSaveInterval Duration        `json:"state_save_interval"`
	Discovery         Discovery       `json:"discovery"`
}

// Discovery finds devices in network ranges, tracks whether each one answers (up or down), and adds
// the ones a credential logs in to as monitoring targets. See the sweep package.
type Discovery struct {
	Enabled bool `json:"enabled"`
	// Ranges are IPv4 CIDRs or single addresses to sweep.
	Ranges []string `json:"ranges,omitempty"`
	// ImportFile is an optional CSV of single hosts (ip,mac,os_name,machine_id), re-read every sweep. A
	// missing or unusable file means no import this sweep, never an empty list.
	ImportFile string `json:"import_file,omitempty"`
	// Ports are the TCP ports probed; an open or refused port proves the host is alive.
	Ports []int `json:"ports,omitempty"`
	// Logins come from the top-level credentials key, by the transport discovery classified a device
	// as. A device whose type has no list is found and tracked only, without logging in.
	// Interval is the full range sweep (finding new devices); StatusInterval re-checks known devices.
	Interval       Duration `json:"interval"`
	StatusInterval Duration `json:"status_interval"`
	// DownAfter is how many missed checks in a row mark a device down.
	DownAfter    int      `json:"down_after"`
	Workers      int      `json:"workers"`
	ProbeTimeout Duration `json:"probe_timeout"`
	MaxHosts     int      `json:"max_hosts"`
	// TargetsFile receives the devices a credential worked on, as monitoring targets; StatePath keeps what
	// was seen, so up/down survives a restart.
	TargetsFile string `json:"targets_file,omitempty"`
	StatePath   string `json:"state_path,omitempty"`
	// Groups limits what is collected from discovered devices; empty means the defaults for their OS.
	Groups []Group `json:"groups,omitempty"`

	// VCenterGuests also checks the guest addresses of the running Windows and Linux VMs a monitored
	// vCenter reports, so they are logged in to and monitored like any discovered device.
	VCenterGuests bool `json:"vcenter_guests,omitempty"`
}

func defaultDiscovery() Discovery {
	return Discovery{Interval: Duration(time.Hour), StatusInterval: Duration(time.Minute), DownAfter: 3, Workers: 128, ProbeTimeout: Duration(time.Second), MaxHosts: 4096,
		Ports: []int{22, 80, 135, 443, 445, 902, 3389, 5985, 5986}, TargetsFile: "discovered-targets.json", StatePath: "discovery-state.json"}
}

func (d Discovery) validate() error {
	if !d.Enabled {
		return nil
	}
	if (len(d.Ranges) == 0 && d.ImportFile == "" && !d.VCenterGuests) || len(d.Ranges) > 256 || len(d.Ports) == 0 || len(d.Ports) > 64 {
		return errors.New("discovery needs ranges, import_file or vcenter_guests (at most 256 ranges) and 1-64 ports")
	}
	if d.Interval <= 0 || d.StatusInterval <= 0 || d.ProbeTimeout <= 0 || time.Duration(d.ProbeTimeout) > 30*time.Second || d.DownAfter < 1 || d.DownAfter > 100 || d.Workers < 1 || d.Workers > 1024 || d.MaxHosts < 1 || d.MaxHosts > 262144 {
		return errors.New("invalid discovery intervals, timeout, down_after, workers or max_hosts")
	}
	if d.TargetsFile == "" || d.StatePath == "" {
		return errors.New("discovery targets_file and state_path are required")
	}
	for i, port := range d.Ports {
		if port < 1 || port > 65535 || slices.Contains(d.Ports[:i], port) {
			return errors.New("discovery ports must be distinct integers in 1..65535")
		}
	}
	return ValidateDisabledGroups(d.Groups)
}

func DefaultConfig() Config {
	schedules := Schedules{}
	for _, g := range Groups {
		interval := 5 * time.Minute
		changes := true
		switch g {
		case System, Storage, Network, Processes, Ping:
			interval = 30 * time.Second
			changes = false
		case Services, Files, Registry:
			interval = 30 * time.Second
		case Hypervisor, IIS, LDAPResponse, DNSResponse:
			changes = false
		}
		schedules[g] = Schedule{Interval: Duration(interval), Timeout: Duration(20 * time.Second), ChangesOnly: changes}
	}
	return Config{WinRM: WinRMConfig{UseSSL: true, CertificateValidation: "full"}, VSphere: VSphereConfig{CertificateValidation: "full"}, Discovery: defaultDiscovery(), Output: DefaultOutputConfig(), Schedules: schedules, StateSaveInterval: Duration(time.Minute), Limits: Limits{Workers: 16, ProtocolWorkers: map[string]int{"local": 2, "ssh": 8, "winrm": 8, "wmi": 4, "snmp": 8}, MaxTargets: 10000, MaxTasks: 150000, MaxRecords: 4096, MaxOutputBytes: 2 << 20, MaxBatchBytes: 4 << 20, MaxStateEntries: 500000, MaxStateBytes: 128 << 20, MaxHeapBytes: 256 << 20, ShutdownTimeout: Duration(30 * time.Second)}}
}

// LoadConfig reads YAML (or JSON) over the defaults, fills the output block's defaults and validates
// everything, so the returned Config is ready for New and delivery.Open.
func LoadConfig(r io.Reader) (Config, error) {
	c := DefaultConfig()
	if err := configdoc.Decode(r, 16<<20, &c); err != nil {
		return c, err
	}
	var err error
	if c.Output, err = NormalizeOutputConfig(c.Output); err != nil {
		return c, err
	}
	return c, c.Validate()
}

func (c Config) Validate() error {
	if _, err := NormalizeOutputConfig(c.Output); err != nil {
		return err
	}
	if strings.TrimSpace(c.CollectorID) == "" || len(c.CollectorID) > 256 {
		return errors.New("collector_id is required and at most 256 bytes")
	}
	l := c.Limits
	if l.Workers < 1 || l.Workers > 256 || l.MaxTargets < 1 || l.MaxTargets > 100000 || l.MaxTasks < 1 || l.MaxTasks > 1500000 {
		return errors.New("invalid worker, target, or task limits")
	}
	if l.MaxRecords < 1 || l.MaxRecords > 100000 || l.MaxOutputBytes < 256 || l.MaxOutputBytes > 64<<20 || l.MaxBatchBytes < 256 || l.MaxBatchBytes > 128<<20 || l.MaxStateEntries < 1 || l.MaxStateBytes < 1024 || l.MaxStateBytes > 4<<30 {
		return errors.New("invalid record, output, batch, or state limits")
	}
	if time.Duration(l.ShutdownTimeout) <= 0 || time.Duration(c.StateSaveInterval) <= 0 {
		return errors.New("shutdown and state save durations must be positive")
	}
	if err := c.Discovery.validate(); err != nil {
		return err
	}
	if err := c.Credentials.validate(); err != nil {
		return err
	}
	if err := c.WinRM.validate(); err != nil {
		return err
	}
	if err := c.VSphere.validate(); err != nil {
		return err
	}
	if err := ValidateExcludeDevices(c.ExcludeDevices); err != nil {
		return err
	}
	if (len(c.Targets) == 0 && !c.Discovery.Enabled && !onLocalVCenter()) || len(c.Targets) > l.MaxTargets {
		return errors.New("targets empty or exceed max_targets")
	}
	known := map[Group]bool{}
	for _, g := range Groups {
		known[g] = true
	}
	if err := ValidateDisabledGroups(c.DisabledGroups); err != nil {
		return err
	}
	for g, s := range c.Schedules {
		if !known[g] || s.Interval <= 0 || s.Timeout <= 0 {
			return fmt.Errorf("invalid schedule %q", g)
		}
	}
	if len(c.Schedules) == 0 {
		return errors.New("schedules required")
	}
	for p, n := range l.ProtocolWorkers {
		if !validProtocol(p) || n < 1 || n > 256 {
			return fmt.Errorf("invalid protocol_workers entry %q", p)
		}
	}
	ids := map[string]bool{}
	tasks := 0
	for _, t := range c.Targets {
		if strings.TrimSpace(t.ID) == "" || len(t.ID) > 256 || ids[t.ID] {
			return errors.New("target IDs must be nonempty, unique, and at most 256 bytes")
		}
		ids[t.ID] = true
		if t.Class != "" && asset.Normalize(string(t.Class)) != t.Class {
			return fmt.Errorf("target %q has unsupported class", t.ID)
		}
		if !validProtocol(t.Transport) {
			return fmt.Errorf("target %q has unsupported transport", t.ID)
		}
		if t.OS != "linux" && t.OS != "windows" && t.OS != "darwin" && t.OS != "freebsd" && t.OS != "network" && t.OS != "esxi" {
			return fmt.Errorf("target %q has unsupported OS", t.ID)
		}
		if t.Transport != "local" && slices.ContainsFunc(c.targetGroups(t), Group.UsesHostTransport) {
			if strings.TrimSpace(t.Address) == "" {
				return fmt.Errorf("remote target %q needs an address", t.ID)
			}
			if len(c.Credentials.For(t.Transport)) == 0 && !t.IsLocalVCenter() {
				return fmt.Errorf("target %q uses %s, so credentials.%s needs at least one name", t.ID, t.Transport, CredentialKind(t.Transport))
			}
		}
		if slices.Contains(c.targetGroups(t), LDAPResponse) && len(c.Credentials.LDAP) == 0 {
			return fmt.Errorf("target %q collects ldap_response, so credentials.ldap needs at least one name", t.ID)
		}
		if strings.ContainsAny(t.Address, "\x00\r\n") || t.Port < 0 || t.Port > 65535 {
			return fmt.Errorf("invalid target address/port for %q", t.ID)
		}
		if t.Transport == "winrm" && t.OS != "windows" || t.Transport == "wmi" && t.OS != "windows" {
			return errors.New("winrm/wmi require windows target")
		}
		if len(t.Options.Files) > 256 || len(t.Options.RegistryPaths) > 256 {
			return errors.New("target path/channel allowlist exceeds limit")
		}
		seen := map[Group]bool{}
		if err := ValidateDisabledGroups(t.DisabledGroups); err != nil {
			return err
		}
		for _, g := range c.configuredGroups(t) {
			if !known[g] || seen[g] {
				return fmt.Errorf("invalid/duplicate target group %q", g)
			}
			seen[g] = true
			if _, ok := c.Schedules[g]; !ok {
				return fmt.Errorf("missing schedule for %q", g)
			}
		}
		for g, d := range t.Intervals {
			if !seen[g] || d <= 0 {
				return errors.New("interval override must name a configured group and be positive")
			}
		}
		tasks += len(c.targetGroups(t))
	}
	if tasks > l.MaxTasks {
		return errors.New("target/group tasks exceed max_tasks")
	}
	return nil
}

func validProtocol(s string) bool {
	switch s {
	case "local", "ssh", "winrm", "wmi", "snmp", "vsphere":
		return true
	}
	return false
}
func ValidateDisabledGroups(groups []Group) error {
	for i, g := range groups {
		if !slices.Contains(Groups, g) || slices.Contains(groups[:i], g) {
			return fmt.Errorf("invalid or duplicate disabled group %q", g)
		}
	}
	return nil
}
func (c Config) targetGroups(t Target) []Group {
	selected := c.configuredGroups(t)
	if len(c.DisabledGroups)+len(t.DisabledGroups) == 0 {
		return selected
	}
	var enabled []Group
	for _, g := range selected {
		if !slices.Contains(c.DisabledGroups, g) && !slices.Contains(t.DisabledGroups, g) {
			enabled = append(enabled, g)
		}
	}
	return enabled
}
func (c Config) configuredGroups(t Target) []Group {
	if len(t.Groups) > 0 {
		return t.Groups
	}
	if t.Transport == "vsphere" {
		return []Group{Hypervisor}
	}
	if t.Transport == "snmp" {
		return []Group{System, Storage, Network, Ping}
	}
	out := []Group{}
	for _, g := range Groups {
		if g == Ping {
			continue
		}
		if g == LDAPResponse || g == DNSResponse {
			if _, scheduled := c.Schedules[g]; scheduled && (g == LDAPResponse && t.Options.LDAP != nil || g == DNSResponse && t.Options.DNS != nil) {
				out = append(out, g)
			}
			continue
		}
		if g == Hypervisor && t.Options.Hypervisor == "" {
			continue
		}
		if g == Registry && (t.OS != "windows" || len(t.Options.RegistryPaths) == 0) || g == IIS && t.OS != "windows" || g == Files && len(t.Options.Files) == 0 {
			continue
		}
		if t.OS == "darwin" || t.OS == "freebsd" {
			switch g {
			case System, Storage, Network, Processes, Files:
			default:
				continue
			}
		}
		if _, ok := c.Schedules[g]; ok {
			out = append(out, g)
		}
	}
	return out
}

// GroupsForTarget returns the same effective group selection used by the runner.
func (c Config) GroupsForTarget(t Target) []Group { return append([]Group(nil), c.targetGroups(t)...) }

// OutputConfig configures the optional HTTP sender. An embedded Runner still
// receives its Sink explicitly; it never starts an exporter on its own.
type OutputConfig struct {
	Endpoint  string `json:"endpoint,omitempty"`
	Format    string `json:"format"` // json, otlp_json, otlp_protobuf
	AllowHTTP bool   `json:"allow_http,omitempty"`
	Gzip      bool   `json:"gzip"`
	TokenEnv  string `json:"token_env,omitempty"`
	Token     string `json:"token,omitempty"` // the bearer token itself; token_env is the alternative that keeps it out of the file
	// ConfigID is stamped on every OTLP resource as config_id. MetricsOnly sends only metrics, to Endpoint plus /v1/metrics.
	// HeartbeatInterval is how often agentless.probe.alive is sent while ConfigID is set.
	ConfigID          string   `json:"config_id,omitempty"`
	MetricsOnly       bool     `json:"metrics_only,omitempty"`
	HeartbeatInterval Duration `json:"heartbeat_interval,omitempty"`
	MaxItems          int      `json:"max_items"`
	MaxPayloadBytes   int      `json:"max_payload_bytes"`
	MaxWireBytes      int      `json:"max_wire_bytes"`
	MaxResponseBytes  int      `json:"max_response_bytes"`
	MaxInFlight       int      `json:"max_in_flight"`
	Timeout           Duration `json:"timeout"`
	// Disk queue in front of the endpoint: the oldest batches are dropped when it is full, and sends
	// retry forever with backoff from retry_initial doubling to retry_max.
	SpoolMaxBytes int64 `json:"spool_max_bytes"`
	// Batching (OTel batch processor style): queued batches are combined into one request, sent once
	// send_batch_size items are waiting or batch_timeout after the oldest arrived. max_items caps it.
	SendBatchSize int      `json:"send_batch_size"`
	BatchTimeout  Duration `json:"batch_timeout"`
	RetryInitial  Duration `json:"retry_initial"`
	RetryMax      Duration `json:"retry_max"`
}

func DefaultOutputConfig() OutputConfig {
	return OutputConfig{Format: "json", Gzip: true, MaxItems: 200, MaxPayloadBytes: 256 << 10, MaxWireBytes: 256 << 10, MaxResponseBytes: 64 << 10, MaxInFlight: 2, Timeout: Duration(30 * time.Second),
		SpoolMaxBytes: 256 << 20, SendBatchSize: 200, BatchTimeout: Duration(time.Second), RetryInitial: Duration(time.Second), RetryMax: Duration(5 * time.Minute), HeartbeatInterval: Duration(15 * time.Second)}
}

// NormalizeOutputConfig also supports an otherwise zero-valued typed config.
// Gzip remains explicit, so callers can disable compression.
func NormalizeOutputConfig(c OutputConfig) (OutputConfig, error) {
	d := DefaultOutputConfig()
	if c.Format == "" {
		c.Format = d.Format
	}
	if c.MaxItems == 0 {
		c.MaxItems = d.MaxItems
	}
	if c.MaxPayloadBytes == 0 {
		c.MaxPayloadBytes = d.MaxPayloadBytes
	}
	if c.MaxWireBytes == 0 {
		c.MaxWireBytes = d.MaxWireBytes
	}
	if c.MaxResponseBytes == 0 {
		c.MaxResponseBytes = d.MaxResponseBytes
	}
	if c.MaxInFlight == 0 {
		c.MaxInFlight = d.MaxInFlight
	}
	if c.Timeout == 0 {
		c.Timeout = d.Timeout
	}
	if c.SpoolMaxBytes == 0 {
		c.SpoolMaxBytes = d.SpoolMaxBytes
	}
	if c.SendBatchSize == 0 {
		c.SendBatchSize = d.SendBatchSize
	}
	if c.BatchTimeout == 0 {
		c.BatchTimeout = d.BatchTimeout
	}
	if c.RetryInitial == 0 {
		c.RetryInitial = d.RetryInitial
	}
	if c.RetryMax == 0 {
		c.RetryMax = d.RetryMax
	}
	if c.HeartbeatInterval == 0 {
		c.HeartbeatInterval = d.HeartbeatInterval
	}
	if c.Format != "json" && c.Format != "otlp_json" && c.Format != "otlp_protobuf" {
		return c, errors.New("output format must be json, otlp_json or otlp_protobuf")
	}
	if c.MaxItems < 1 || c.MaxItems > 10000 || c.MaxInFlight < 1 || c.MaxInFlight > 32 {
		return c, errors.New("output item or concurrency limit is out of range")
	}
	if c.MaxPayloadBytes < 256 || c.MaxPayloadBytes > 64<<20 || c.MaxWireBytes < 256 || c.MaxWireBytes > 64<<20 || c.MaxResponseBytes < 64 || c.MaxResponseBytes > 4<<20 {
		return c, errors.New("output byte limit is out of range")
	}
	if c.Timeout < Duration(time.Millisecond) || c.Timeout > Duration(10*time.Minute) {
		return c, errors.New("output timeout must be between 1ms and 10m")
	}
	if c.SpoolMaxBytes < 1<<20 || c.SpoolMaxBytes > 1<<40 {
		return c, errors.New("output spool_max_bytes must be between 1 MiB and 1 TiB")
	}
	c.SendBatchSize = min(c.SendBatchSize, c.MaxItems) // a request never holds more than max_items
	if c.SendBatchSize < 1 || c.BatchTimeout > Duration(time.Minute) {
		return c, errors.New("output send_batch_size must be at least 1 and batch_timeout at most 1m")
	}
	if c.RetryInitial < Duration(time.Millisecond) || c.RetryMax < c.RetryInitial || c.RetryMax > Duration(time.Hour) {
		return c, errors.New("output retry_initial must be at least 1ms and retry_max between it and 1h")
	}
	if strings.ContainsAny(c.TokenEnv, "\x00\r\n") || len(c.TokenEnv) > 256 {
		return c, errors.New("invalid output token environment reference")
	}
	if strings.ContainsAny(c.Token, "\x00\r\n ") || len(c.Token) > 4096 || c.Token != "" && c.TokenEnv != "" {
		return c, errors.New("output token must be one line without spaces, and not set together with token_env")
	}
	if strings.ContainsAny(c.ConfigID, "\x00\r\n") || len(c.ConfigID) > 256 {
		return c, errors.New("invalid output config_id")
	}
	if (c.ConfigID != "" || c.MetricsOnly) && c.Format == "json" {
		return c, errors.New("output config_id and metrics_only need format otlp_json or otlp_protobuf")
	}
	if c.HeartbeatInterval < Duration(time.Second) || c.HeartbeatInterval > Duration(time.Hour) {
		return c, errors.New("output heartbeat_interval must be between 1s and 1h")
	}
	if c.Endpoint != "" {
		u, err := url.Parse(c.Endpoint)
		if err != nil || u.Hostname() == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" || u.Scheme != "https" && (u.Scheme != "http" || !c.AllowHTTP) {
			return c, errors.New("output endpoint requires HTTPS, or HTTP with allow_http; credentials and queries are not allowed in URLs")
		}
	}
	return c, nil
}

// CredentialPools names the logins to use, by the kind of device they open. Only names live here: the
// secrets are resolved at run time. Discovery and monitoring share these lists; a target never names a
// credential itself. Each list is tried in order when a device rejects a login, and the one that worked
// is remembered per device.
type CredentialPools struct {
	Windows []string `json:"windows,omitempty"` // winrm and wmi targets
	Linux   []string `json:"linux,omitempty"`   // ssh targets
	SNMP    []string `json:"snmp,omitempty"`    // snmp targets
	VSphere []string `json:"vsphere,omitempty"` // vsphere targets
	LDAP    []string `json:"ldap,omitempty"`    // the ldap_response group's directory bind
}

// CredentialKind is the credentials key a transport reads: winrm and wmi use windows, ssh uses linux.
func CredentialKind(transport string) string {
	switch transport {
	case "winrm", "wmi":
		return "windows"
	case "ssh":
		return "linux"
	}
	return transport
}

// For returns the names for a transport, or nil when there are none (local needs no login).
func (p CredentialPools) For(transport string) []string {
	switch CredentialKind(transport) {
	case "windows":
		return p.Windows
	case "linux":
		return p.Linux
	case "snmp":
		return p.SNMP
	case "vsphere":
		return p.VSphere
	}
	return nil
}

func (p CredentialPools) validate() error {
	for kind, refs := range map[string][]string{"windows": p.Windows, "linux": p.Linux, "snmp": p.SNMP, "vsphere": p.VSphere, "ldap": p.LDAP} {
		if len(refs) > 16 {
			return fmt.Errorf("credentials.%s has more than 16 names", kind)
		}
		for i, ref := range refs {
			if ref == "" || len(ref) > 128 || strings.ContainsAny(ref, "\x00\r\n") || slices.Contains(refs[:i], ref) {
				return fmt.Errorf("credentials.%s has an empty, invalid or duplicate name", kind)
			}
		}
	}
	return nil
}

// LocalAppliance is the vCenter Server appliance the agent runs on.
type LocalAppliance struct {
	// Endpoint is the name the appliance's certificate is issued to: the address of its vCenter.
	Endpoint string
	// Names are the appliance's certificate names, host name and interface addresses, lowercased.
	Names []string
	// Provisional means the certificate could not be read yet (the appliance is still starting):
	// Endpoint is its host name or address until it can.
	Provisional bool
}

// HypervisorVCenterAppliance is the hypervisor option of the local target on a vCenter Server
// appliance: its hypervisor group reads the appliance's vMon services on the appliance itself.
const HypervisorVCenterAppliance = "vcenter_appliance"

// DetectLocalVCenter reports the vCenter Server appliance the agent runs on. The hypervisor package
// sets it; without that package nothing is detected.
var DetectLocalVCenter = func() (LocalAppliance, bool) { return LocalAppliance{}, false }

func onLocalVCenter() bool {
	_, ok := DetectLocalVCenter()
	return ok
}

// WithLocalVCenter returns c ready for the vCenter Server appliance the agent runs on, and c as it is
// anywhere else. Two targets monitor the appliance and report one resource, the vCenter's: a vsphere
// target for its vCenter (the first one configured or discovered at one of the appliance's names,
// else one added at its certificate name) and a local target for its operating system and vMon
// services (the first one configured, else one added). An excluded vCenter is left as it is.
func (c Config) WithLocalVCenter() Config {
	local, ok := DetectLocalVCenter()
	if !ok || local.Endpoint == "" {
		return c
	}
	targets := slices.Clone(c.Targets)
	center, host := -1, -1
	for i, t := range targets {
		if t.Transport == "vsphere" && center < 0 && slices.Contains(local.Names, strings.ToLower(AddressHost(t.Address))) {
			center = i
		} else if t.Transport == "local" && host < 0 {
			host = i
		}
	}
	if center < 0 {
		targets = append(targets, Target{ID: local.Endpoint, OS: "esxi", Transport: "vsphere", Address: local.Endpoint})
		center = len(targets) - 1
	}
	if c.Excluded(targets[center]) {
		return c
	}
	if host < 0 {
		id := "local"
		if slices.ContainsFunc(targets, func(t Target) bool { return t.ID == id }) {
			id = targets[center].ID + "/local"
		}
		targets = append(targets, Target{ID: id, OS: "linux", Transport: "local"})
		host = len(targets) - 1
	}
	vc, sys := &targets[center], &targets[host]
	labels := maps.Clone(sys.Labels)
	if labels == nil && len(vc.Labels) > 0 {
		labels = map[string]string{}
	}
	maps.Copy(labels, vc.Labels)
	vc.Class, vc.Resource, vc.Labels = asset.VirtualizationManager, vc.ID, labels
	sys.Class, sys.Resource, sys.Labels = asset.VirtualizationManager, vc.ID, maps.Clone(labels)
	sys.Options.Hypervisor = HypervisorVCenterAppliance
	if len(sys.Groups) > 0 && !slices.Contains(sys.Groups, Hypervisor) {
		sys.Groups = append(slices.Clone(sys.Groups), Hypervisor)
	}
	if sys.Address == "" {
		sys.Address = AddressHost(vc.Address)
	}
	c.Targets = targets
	return c
}

// AddressHost reduces an address (host, host:port or URL) to its host.
func AddressHost(address string) string {
	if _, rest, ok := strings.Cut(address, "://"); ok {
		address = rest
	}
	address, _, _ = strings.Cut(address, "/")
	if host, _, err := net.SplitHostPort(address); err == nil {
		return host
	}
	return address
}

// UsableHostname reports whether name can stand for a host: not empty, an IP address or localhost.
func UsableHostname(name string) bool {
	lower := strings.ToLower(name)
	return lower != "" && lower != "localhost" && !strings.HasPrefix(lower, "localhost.") && net.ParseIP(name) == nil
}

// PossibleVCenters are the IDs of the monitored vsphere targets that may be vCenters: every one not
// excluded and not marked class hypervisor (ESXi).
func (c Config) PossibleVCenters() []string {
	var ids []string
	for _, t := range c.Targets {
		if t.Transport == "vsphere" && t.Class != asset.Hypervisor && !c.Excluded(t) {
			ids = append(ids, t.ID)
		}
	}
	return ids
}

// Bind returns the target with the logins its transport (and its LDAP check) use, taken from
// Credentials. Call it on every target before collecting: targets from a file or discovery carry none.
func (c Config) Bind(t Target) Target {
	t.CredentialRefs = slices.Clone(c.Credentials.For(t.Transport))
	if t.Transport == "winrm" {
		t.WinRM = c.WinRM.Settings()
	}
	if t.Transport == "vsphere" {
		t.VSphereSkipVerify = c.VSphere.SkipVerify()
		t.ExcludeDevices = slices.Clone(c.ExcludeDevices)
		if !t.IsLocalVCenter() {
			t.ApplianceCredentialRefs = slices.Clone(c.Credentials.Linux)
		}
		for _, id := range c.PossibleVCenters() {
			if id != t.ID {
				t.VSpherePeers = append(t.VSpherePeers, id)
			}
		}
	}
	if t.Options.LDAP != nil {
		ldap := *t.Options.LDAP
		ldap.CredentialRefs = slices.Clone(c.Credentials.LDAP)
		t.Options.LDAP = &ldap
	}
	return t
}

// WinRMConfig is the one place the WinRM connection is set, for every winrm target and for discovery.
// It matches the agent's winrm protocol block (useSsl, certificateValidation).
type WinRMConfig struct {
	// UseSSL true (default) talks HTTPS on port 5986; false talks HTTP on 5985. NTLM then runs without
	// transport encryption, so the host must allow it (AllowUnencrypted) and the network must be trusted.
	UseSSL bool `json:"use_ssl"`
	// CertificateValidation applies to HTTPS only: full (default) verifies the listener certificate
	// against the system roots plus the login's _TLS_CA_FILE; none accepts any certificate, so use it
	// only on a trusted lab network.
	CertificateValidation string `json:"certificate_validation"`
}

func (w WinRMConfig) validate() error {
	if w.CertificateValidation != "" && w.CertificateValidation != "full" && w.CertificateValidation != "none" {
		return errors.New("winrm certificate_validation must be full or none")
	}
	return nil
}

// Settings returns the per-target form of the block.
func (w WinRMConfig) Settings() WinRMSettings {
	return WinRMSettings{HTTP: !w.UseSSL, SkipVerify: w.UseSSL && w.CertificateValidation == "none"}
}

// VSphereConfig is the one place the vSphere API connection is set, for every vsphere target and for
// discovery.
type VSphereConfig struct {
	// CertificateValidation: full (default) verifies the ESXi or vCenter certificate against the system
	// roots plus the login's _TLS_CA_FILE, name included; none accepts any certificate, so use it only
	// on a trusted lab network.
	CertificateValidation string `json:"certificate_validation"`
}

func (v VSphereConfig) validate() error {
	if v.CertificateValidation != "" && v.CertificateValidation != "full" && v.CertificateValidation != "none" {
		return errors.New("vsphere certificate_validation must be full or none")
	}
	return nil
}

// SkipVerify reports whether certificates go unchecked (certificate_validation: none).
func (v VSphereConfig) SkipVerify() bool { return v.CertificateValidation == "none" }

// Port is the default WinRM port for this configuration.
func (w WinRMConfig) Port() int {
	if w.UseSSL {
		return 5986
	}
	return 5985
}
