// Package hostmonitor provides bounded, scheduled host telemetry collection.
// It never installs services, changes global Go runtime settings, or executes on import.
package hostmonitor

import (
	"context"
	"encoding/json"
	"time"

	"github.com/Ceburu-Systems-Inc/ceburu-host-monitor/asset"
)

const SchemaVersion = "1.0.0"

// Version is the build version sent as service.version; set it with -ldflags "-X github.com/Ceburu-Systems-Inc/ceburu-host-monitor.Version=1.2.3".
var Version = "dev"

type Group string

const (
	System       Group = "system"
	Storage      Group = "storage"
	Network      Group = "network"
	Processes    Group = "processes"
	Services     Group = "services"
	Registry     Group = "registry"
	Files        Group = "files"
	IIS          Group = "iis"
	Hypervisor   Group = "hypervisor"
	LDAPResponse Group = "ldap_response"
	DNSResponse  Group = "dns_response"
	Ping         Group = "ping"
)

var Groups = []Group{System, Storage, Network, Processes, Services, Registry, Files, IIS, Hypervisor, LDAPResponse, DNSResponse, Ping}

// UsesHostTransport reports whether collection needs a local or remote host session.
func (g Group) UsesHostTransport() bool {
	return g != LDAPResponse && g != DNSResponse && g != Ping
}

type Target struct {
	DisabledGroups []Group     `json:"disabled_groups,omitempty"`
	ID             string      `json:"id"`
	Class          asset.Class `json:"class,omitempty"`
	Address        string      `json:"address,omitempty"`
	OS             string      `json:"os"`
	Transport      string      `json:"transport"` // local, ssh, winrm, wmi, snmp
	Port           int         `json:"port,omitempty"`
	// CredentialRefs is the ordered pool for this target's transport, filled from Config.Credentials by
	// Config.Bind. It is never read from or written to a file: logins are configured once, under the
	// top-level credentials key. They are tried in turn when authentication fails; the one that worked
	// is remembered per target.
	CredentialRefs []string `json:"-"`
	// WinRM is the shared winrm block (use_ssl, certificate_validation) bound by Config.Bind; never read
	// from a file. The zero value is HTTPS with the certificate verified.
	WinRM     WinRMSettings      `json:"-"`
	Labels    map[string]string  `json:"labels,omitempty"`
	Options   TargetOptions      `json:"options,omitempty"`
	Groups    []Group            `json:"groups,omitempty"`
	Intervals map[Group]Duration `json:"intervals,omitempty"`

	// Bound by Config.Bind for a vsphere target, never read from a file: VSpherePeers are the other
	// monitored vsphere targets that may be vCenters, whose inventories an ESXi host waits for before
	// signing in; ExcludeDevices is exclude_devices, the hosts a vCenter leaves out; VSphereSkipVerify
	// is vsphere.certificate_validation: none.
	VSpherePeers      []string `json:"-"`
	ExcludeDevices    []string `json:"-"`
	VSphereSkipVerify bool     `json:"-"`

	// ApplianceCredentialRefs is credentials.linux, bound by Config.Bind for a vsphere target: the
	// logins tried for the vCenter appliance's SSH readings.
	ApplianceCredentialRefs []string `json:"-"`

	// Resource is set by Config.WithLocalVCenter on a vCenter Server appliance, never read from a
	// file: the ID of the vCenter target whose resource this target's batches report under. On that
	// vCenter target it is its own ID.
	Resource string `json:"-"`
}

// OriginLabel marks a discovered target that exists only because a vCenter reported its VM
// (OriginVCenterVM); its id is "vm:" and the VM's instance UUID.
const (
	OriginLabel       = "origin"
	OriginVCenterVM   = "vcenter_vm"
	VCenterVMIDPrefix = "vm:"
)

// VMGuest is a running Windows or Linux VM a vCenter reported with VMware Tools: its IPv4 guest
// addresses (primary first) and the identity a target created for it carries.
type VMGuest struct {
	InstanceUUID, Hostname string
	IPs                    []string
}

// CredentialPool returns every credential name this target may use, in the order configured.
func (t Target) CredentialPool() []string { return t.CredentialRefs }

// IsLocalVCenter reports whether t is the vCenter of the appliance the agent runs on.
func (t Target) IsLocalVCenter() bool { return t.Resource != "" && t.Resource == t.ID }

// WinRMSettings are the connection settings every winrm target shares. The zero value is the secure
// default: HTTPS on 5986 with the listener certificate verified.
type WinRMSettings struct {
	HTTP       bool // plain HTTP on 5985 (winrm.use_ssl: false)
	SkipVerify bool // HTTPS without checking the listener certificate (winrm.certificate_validation: none)
}

type LDAPOptions struct {
	Host     string `json:"host"`
	Port     int    `json:"port,omitempty"`
	BaseDN   string `json:"base_dn,omitempty"`
	StartTLS bool   `json:"start_tls,omitempty"`
	// CredentialRefs is filled from Config.Credentials.LDAP by Config.Bind; never read from a file.
	CredentialRefs []string `json:"-"`
}
type DNSOptions struct {
	Port   int    `json:"port,omitempty"`
	Server string `json:"server"` // literal IP, port 53
	Name   string `json:"name"`
	Type   string `json:"type,omitempty"`
}
type TargetOptions struct {
	LDAP          *LDAPOptions `json:"ldap,omitempty"`
	DNS           *DNSOptions  `json:"dns,omitempty"`
	Files         []string     `json:"files,omitempty"`
	RegistryPaths []string     `json:"registry_paths,omitempty"`
	Hypervisor    string       `json:"hypervisor,omitempty"` // hyperv, libvirt, vcenter_appliance; vsphere transport uses vSphere API
	LibvirtURI    string       `json:"libvirt_uri,omitempty"`
	SNMPVersion   string       `json:"snmp_version,omitempty"` // 3 (default) or 2c (explicit plaintext opt-in)
	SNMPContext   string       `json:"snmp_context,omitempty"`
}

// Metric values are present only when measured. Cumulative counters are never
// mislabeled as rates; downstream consumers may derive rates across resets.
type Metric struct {
	Value float64 `json:"value"`
	Unit  string  `json:"unit"`
	Type  string  `json:"type"` // gauge or counter
}

type Record struct {
	ID         string            `json:"id"`
	Attributes map[string]any    `json:"attributes,omitempty"`
	Metrics    map[string]Metric `json:"metrics,omitempty"`
}

type Request struct {
	Target         Target
	Group          Group
	Cursor         json.RawMessage
	MaxRecords     int
	MaxOutputBytes int
	// Interval is the group's poll interval; vSphere sizes its performance window to it.
	Interval time.Duration
}

type Result struct {
	Records []Record        `json:"records"`
	Cursor  json.RawMessage `json:"cursor,omitempty"`
	// Partial preserves previously seen entries; missing rows are not removals.
	Partial bool `json:"partial,omitempty"`
	// Events are append-only records, deduplicated by stable record ID.
	Events bool `json:"events,omitempty"`
}

// Collector must honor context cancellation, enforce Request limits while
// reading, and return errors instead of fabricated zeros. Calls can overlap for
// different targets. Each target/group has at most one in-flight collection.
type Collector interface {
	Collect(context.Context, Request) (Result, error)
}
type CollectorFunc func(context.Context, Request) (Result, error)

func (f CollectorFunc) Collect(ctx context.Context, req Request) (Result, error) { return f(ctx, req) }

type Change struct {
	Operation string  `json:"operation"` // added, changed, removed
	ID        string  `json:"id"`
	Record    *Record `json:"record,omitempty"`
}

type Health struct {
	Status              string `json:"status"`
	Code                string `json:"code,omitempty"`
	Message             string `json:"message,omitempty"`
	ConsecutiveFailures int    `json:"consecutive_failures,omitempty"`
	DurationMS          int64  `json:"duration_ms"`
	Partial             bool   `json:"partial,omitempty"`
}

type Batch struct {
	SchemaVersion string         `json:"schema_version"`
	ID            string         `json:"id"`
	ObservedAt    time.Time      `json:"observed_at"`
	CollectorID   string         `json:"collector_id"`
	Target        TargetIdentity `json:"target"`
	Group         Group          `json:"group"`
	Records       []Record       `json:"records,omitempty"`
	Changes       []Change       `json:"changes,omitempty"`
	Health        Health         `json:"health"`
}

type TargetIdentity struct {
	ID        string            `json:"id"`
	Class     asset.Class       `json:"class,omitempty"`
	Address   string            `json:"address,omitempty"`
	OS        string            `json:"os"`
	Transport string            `json:"transport"`
	Labels    map[string]string `json:"labels,omitempty"`
	// Resource is the ID of the target whose resource the batch reports under when it is not its own
	// (Target.Resource).
	Resource string `json:"resource,omitempty"`
}

// Sink returns nil only after accepting the batch. A durable Sink can provide
// at-least-once delivery; the runner advances change state only after acceptance.
// Sink implementations must support concurrent calls and honor ctx.
type Sink interface {
	Write(context.Context, Batch) error
}
type SinkFunc func(context.Context, Batch) error

func (f SinkFunc) Write(ctx context.Context, b Batch) error { return f(ctx, b) }
