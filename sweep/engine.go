package sweep

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"os"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	hostmonitor "github.com/Ceburu-Systems-Inc/ceburu-host-monitor"
	"github.com/Ceburu-Systems-Inc/ceburu-host-monitor/transport"
)

// ReachabilityGroup names the batches this package emits. It is not a collector group: nothing polls
// it on a schedule, the engine writes it after each probe.
const ReachabilityGroup hostmonitor.Group = "reachability"

// Engine runs the two loops: a full range sweep that finds new devices and a quicker status check
// that keeps up/down current for the ones already known.
type Engine struct {
	Config hostmonitor.Discovery
	// Credentials are the shared logins from the top-level credentials key. A device is tried only with
	// the list for the transport it was classified as.
	Credentials hostmonitor.CredentialPools
	// WinRM is the shared winrm block: it decides whether 5986 (HTTPS) or 5985 (HTTP) marks a host as WinRM.
	WinRM       hostmonitor.WinRMConfig
	CollectorID string
	Store       *Store
	Sink        hostmonitor.Sink
	// Identify logs in to a candidate target with its credential pool: the system group, or the
	// hypervisor group for a vSphere endpoint.
	Identify hostmonitor.Collector
	Probe    ProbeFunc
	Logger   *slog.Logger
	Now      func() time.Time
	// Skip lists addresses already configured by hand; they are tracked but never added as targets.
	Skip map[string]bool
	// Exclude is the config's exclude_devices. Discovery finds, classifies and tracks these devices like any
	// other, but never logs in to one over SSH, WinRM or WMI, as the C++ agent's discovery does not; an SNMP
	// read, which that agent's discovery also makes, is still allowed.
	Exclude []string
	// IdentifyWorkers bounds concurrent logins (default 8): each one may try several credentials.
	IdentifyWorkers int

	// VSphereProbe asks a device with 443 open whether it is ESXi or vCenter (default probeVSphere),
	// only when credentials.vsphere names a login to try.
	VSphereProbe func(ctx context.Context, ip string) string
	// Guests lists the VM guests vCenters reported; each sweep checks their addresses when
	// Config.VCenterGuests is set.
	Guests func() []hostmonitor.VMGuest
	// VSphere is the shared vsphere block: certificate_validation for the discovery login.
	VSphere hostmonitor.VSphereConfig
	// VCenterOwner returns the vCenter target whose inventory lists an address, or "". A device a
	// vCenter owns is left to it: discovery does not log in to it.
	VCenterOwner func(address string) string
	// AwaitVCenters waits, bounded, until the monitored vCenters have listed the hosts they manage.
	AwaitVCenters func(context.Context)

	targetsMu sync.Mutex
	listMu    sync.Mutex
	list      *ImportList // last good import file; kept when a later read fails

	passMu     sync.Mutex
	cancelPass context.CancelFunc // set while a pass runs
	passDone   chan struct{}      // closed when that pass ends
	requested  chan struct{}
}

func (e *Engine) now() time.Time {
	if e.Now != nil {
		return e.Now()
	}
	return time.Now()
}

func (e *Engine) logger() *slog.Logger {
	if e.Logger != nil {
		return e.Logger
	}
	return slog.Default()
}

// Summary counts one pass.
type Summary struct {
	Probed        int `json:"probed"`
	Alive         int `json:"alive"`
	New           int `json:"new"`
	WentDown      int `json:"went_down"`
	CameUp        int `json:"came_up"`
	Authenticated int `json:"authenticated"`
	Unidentified  int `json:"unidentified"`
}

// Sweep probes every address in the ranges, remembers what answered, then logs in to new devices that
// look monitorable.
func (e *Engine) Sweep(ctx context.Context) (Summary, error) {
	addresses, err := Expand(e.Config.Ranges, e.Config.MaxHosts)
	if err != nil {
		return Summary{}, err
	}
	have := make(map[string]bool, len(addresses))
	for _, ip := range addresses {
		have[ip] = true
	}
	add := func(ip string) {
		if !have[ip] {
			have[ip] = true
			addresses = append(addresses, ip)
		}
	}
	list := e.loadList()
	if list != nil {
		for _, ip := range list.Order {
			add(ip)
		}
	}
	// A VM none of whose guest addresses a range or the import file names is checked at its first
	// address and, monitored, becomes a target of its own (vm:<instance uuid>); one that is named is
	// that target, and its VM identity comes from the vCenter batch.
	inScope := maps.Clone(have)
	guests := map[string]hostmonitor.VMGuest{}
	if e.Config.VCenterGuests && e.Guests != nil {
		for _, g := range e.Guests() {
			if len(g.IPs) == 0 || slices.ContainsFunc(g.IPs, func(ip string) bool { return inScope[ip] }) {
				continue
			}
			if _, taken := guests[g.IPs[0]]; !taken {
				guests[g.IPs[0]] = g
				add(g.IPs[0])
			}
		}
	}
	// Known devices outside today's ranges are still checked, so a removed range does not freeze them.
	for _, entry := range e.Store.All() {
		add(entry.IP)
	}
	summary, err := e.check(ctx, addresses, true)
	if err != nil {
		return summary, err
	}
	e.identifyAll(ctx, &summary)
	for _, entry := range e.Store.All() {
		g, guest := guests[entry.IP]
		if !guest && (entry.VM == "" || e.Config.VCenterGuests && !inScope[entry.IP]) {
			continue
		}
		e.Store.Update(entry.IP, func(en *Entry, _ bool) {
			en.VM, en.VMHostname, en.SecondaryIPs = "", "", nil
			if guest {
				en.VM, en.VMHostname, en.SecondaryIPs = g.InstanceUUID, g.Hostname, slices.Clone(g.IPs[1:])
			}
		})
	}
	e.reconcile(list)
	return summary, errors.Join(ctx.Err(), e.Store.Save())
}

// Status re-probes only the devices already known.
func (e *Engine) Status(ctx context.Context) (Summary, error) {
	var addresses []string
	for _, entry := range e.Store.All() {
		addresses = append(addresses, entry.IP)
	}
	summary, err := e.check(ctx, addresses, false)
	if err != nil {
		return summary, err
	}
	return summary, errors.Join(ctx.Err(), e.Store.Save())
}

func (e *Engine) check(ctx context.Context, addresses []string, sweeping bool) (Summary, error) {
	probe := e.Probe
	if probe == nil {
		probe = Probe
	}
	timeout := time.Duration(e.Config.ProbeTimeout)
	jobs := make(chan string)
	var wg sync.WaitGroup
	var mu sync.Mutex
	var summary Summary
	var emitErr error
	for range min(e.Config.Workers, max(1, len(addresses))) {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for ip := range jobs {
				host := probe(ctx, ip, e.Config.Ports, timeout)
				if ctx.Err() != nil {
					continue // a cancelled probe says nothing about the device
				}
				if known, _ := e.Store.Get(ip); sweeping && len(e.Credentials.VSphere) > 0 && slices.Contains(host.Open, 443) && vsphereDue(known, e.now()) {
					vsphereProbe := e.VSphereProbe
					if vsphereProbe == nil {
						vsphereProbe = probeVSphere
					}
					host.VSphere = vsphereProbe(ctx, ip)
					if ctx.Err() != nil {
						continue
					}
				}
				entry, transition, ok := e.apply(host, sweeping)
				mu.Lock()
				summary.Probed++
				if host.Alive {
					summary.Alive++
				}
				switch transition {
				case "new":
					summary.New++
				case "down":
					summary.WentDown++
				case "up":
					summary.CameUp++
				}
				mu.Unlock()
				if !ok {
					continue
				}
				// A device never seen answering is not reported; "down" needs something that was up.
				if err := e.emit(ctx, entry, host, transition); err != nil {
					mu.Lock()
					emitErr = errors.Join(emitErr, err)
					mu.Unlock()
				}
			}
		}()
	}
	for _, ip := range addresses {
		select {
		case jobs <- ip:
		case <-ctx.Done():
		}
	}
	close(jobs)
	wg.Wait()
	return summary, errors.Join(ctx.Err(), emitErr)
}

// apply folds one probe into the store and names the transition ("new", "up", "down", or "").
func (e *Engine) apply(host Host, sweeping bool) (Entry, string, bool) {
	now := e.now()
	transition := ""
	banners := map[string]string{}
	for port, text := range host.Banners {
		banners[strconv.Itoa(port)] = text
	}
	listed := e.hint(host.IP) != nil
	if !host.Alive && !listed {
		if _, known := e.Store.Get(host.IP); !known {
			return Entry{}, "", false
		}
	}
	entry, ok := e.Store.Update(host.IP, func(en *Entry, created bool) {
		en.Checked = now
		if created {
			en.FirstSeen = now
		}
		if host.Alive {
			wasDown := !created && !en.Up
			en.Misses = 0
			en.Up = true
			en.LastSeen = now
			en.RTTMillis = float64(host.RTT.Microseconds()) / 1000
			if created {
				transition = "new"
			} else if wasDown {
				transition = "up"
			}
			if host.VSphere != "" {
				if host.VSphere == vsphereUnreachable || host.VSphere == vsphereInconclusive {
					en.VSphereFailures++
				} else {
					en.VSphereFailures = 0
				}
				en.VSphere, en.VSphereChecked = host.VSphere, now
			} else if slices.Contains(host.Open, 443) {
				host.VSphere = en.VSphere
			}
			// A short probe of a known device reports the same ports; keep the richest view.
			if sweeping || created || len(host.Open) > 0 {
				en.OpenPorts, en.Banners = host.Open, banners
				en.Guess = Classify(host, e.WinRM)
			}
			return
		}
		en.Misses++
		if created && listed {
			transition = "unreachable" // named by the file, never answered
		}
		if en.Up && en.Misses >= e.Config.DownAfter {
			en.Up = false
			transition = "down"
		}
	})
	if ok {
		entry, _ = e.Store.Update(host.IP, func(en *Entry, _ bool) { e.applyHint(en) })
	}
	return entry, transition, ok
}

// loadList re-reads the import file. A missing file means no import; an unreadable one or one with no
// usable row keeps the last good list, so a broken file never makes listed hosts disappear.
func (e *Engine) loadList() *ImportList {
	e.listMu.Lock()
	defer e.listMu.Unlock()
	if e.Config.ImportFile == "" {
		return nil
	}
	list, err := ReadImportFile(e.Config.ImportFile, e.Config.MaxHosts)
	switch {
	case errors.Is(err, os.ErrNotExist):
		e.list = nil
		e.logger().Info("discovery_import_file_absent", "path", e.Config.ImportFile)
	case err != nil:
		e.logger().Error("discovery_import_unusable", "error", err.Error(), "keeping_previous", e.list != nil)
	default:
		e.list = list
		e.logger().Info("discovery_import_loaded", "hosts", len(list.Hints), "rejected", list.Rejected, "duplicates", list.Duplicates, "problems", list.Problems)
	}
	return e.list
}

func (e *Engine) hint(ip string) *Hint {
	e.listMu.Lock()
	defer e.listMu.Unlock()
	if e.list == nil {
		return nil
	}
	if h, ok := e.list.Hints[ip]; ok {
		return &h
	}
	return nil
}

// applyHint copies the file's words onto the entry and notes where they disagree with what was
// observed. It never changes the observed guess, the transport or the credentials.
func (e *Engine) applyHint(en *Entry) {
	h := e.hint(en.IP)
	if h == nil {
		return
	}
	en.Listed, en.ImportOS, en.ImportMAC, en.ImportMachine = true, h.OSName, h.MAC, h.MachineID
	var notes []string
	if fileOS := osFromName(h.OSName); fileOS != "" && en.Guess.OS != "" && fileOS != en.Guess.OS {
		notes = append(notes, fmt.Sprintf("file says %s (%q), discovery says %s", fileOS, h.OSName, en.Guess.OS))
	}
	if h.MachineID != "" && en.MachineID != "" && !sameMachineID(h.MachineID, en.MachineID) {
		notes = append(notes, "file machine_id differs from the one the device reported")
	}
	en.Comment = strings.Join(notes, "; ")
}

// reconcile drops entries that existed only because an earlier list named them and no longer does,
// and clears the hint on the rest. Devices that ever answered are kept.
func (e *Engine) reconcile(list *ImportList) {
	if e.Config.ImportFile == "" || (list == nil && !errors.Is(statErr(e.Config.ImportFile), os.ErrNotExist)) {
		return
	}
	for _, entry := range e.Store.All() {
		if !entry.Listed || (list != nil && list.Hints[entry.IP].IP != "") {
			continue
		}
		if entry.LastSeen.IsZero() {
			e.Store.Delete(entry.IP)
			continue
		}
		e.Store.Update(entry.IP, func(en *Entry, _ bool) {
			en.Listed, en.ImportOS, en.ImportMAC, en.ImportMachine, en.Comment = false, "", "", "", ""
		})
	}
}

func statErr(path string) error {
	_, err := os.Stat(path)
	return err
}

// emit writes one reachability batch: up is the confirmed state, probe_alive the raw last answer.
func (e *Engine) emit(ctx context.Context, entry Entry, host Host, transition string) error {
	if e.Sink == nil {
		return nil
	}
	metrics := map[string]hostmonitor.Metric{
		"up":                 {Value: boolValue(entry.Up), Unit: "1", Type: "gauge"},
		"probe_alive":        {Value: boolValue(host.Alive), Unit: "1", Type: "gauge"},
		"consecutive_misses": {Value: float64(entry.Misses), Unit: "1", Type: "gauge"},
		"open_ports":         {Value: float64(len(entry.OpenPorts)), Unit: "1", Type: "gauge"},
	}
	if host.Alive {
		metrics["rtt"] = hostmonitor.Metric{Value: entry.RTTMillis, Unit: "ms", Type: "gauge"}
	}
	status := "up"
	if !entry.Up {
		status = "down"
	}
	attrs := map[string]any{"address": entry.IP, "status": status, "os_source": "discovery", "first_seen": entry.FirstSeen, "authenticated": entry.Authenticated,
		"os_guess": entry.Guess.OS, "transport_guess": entry.Guess.Transport, "guess_reason": entry.Guess.Reason, "open_ports": entry.OpenPorts, "banners": entry.Banners}
	if !entry.LastSeen.IsZero() {
		attrs["last_seen"] = entry.LastSeen
	}
	if transition != "" {
		attrs["transition"] = transition
	}
	if entry.Credential != "" {
		attrs["credential_ref"] = entry.Credential
	}
	if entry.Listed {
		attrs["listed"] = true
		attrs["import_os_name"] = entry.ImportOS
		if entry.ImportMAC != "" {
			attrs["import_mac"] = entry.ImportMAC
		}
		if entry.ImportMachine != "" {
			attrs["import_machine_id"] = entry.ImportMachine
		}
		if entry.Comment != "" {
			attrs["import_comment"] = entry.Comment
		}
		// The file fills only what discovery could not find.
		if entry.Guess.OS == "" {
			if fileOS := osFromName(entry.ImportOS); fileOS != "" {
				attrs["os_guess"], attrs["os_source"] = fileOS, "import"
			}
		}
		if entry.LastSeen.IsZero() {
			status = "unreachable"
			attrs["status"] = status
			attrs["unreachable_reason"] = "no probed port answered"
		}
	}
	if entry.Hostname != "" {
		attrs["hostname"] = entry.Hostname
	}
	observed := e.now().UTC()
	sum := sha256.Sum256([]byte(e.CollectorID + "|" + entry.IP + "|" + observed.Format(time.RFC3339Nano)))
	os, transport := entry.Guess.OS, entry.Guess.Transport
	if os == "" {
		os = "unknown"
	}
	if transport == "" {
		transport = "none"
	}
	batch := hostmonitor.Batch{SchemaVersion: hostmonitor.SchemaVersion, ID: hex.EncodeToString(sum[:16]), ObservedAt: observed, CollectorID: e.CollectorID,
		Target: hostmonitor.TargetIdentity{ID: entry.IP, Address: entry.IP, OS: os, Transport: transport, Labels: map[string]string{"discovered": "true"}},
		Group:  ReachabilityGroup, Records: []hostmonitor.Record{{ID: entry.IP, Attributes: attrs, Metrics: metrics}},
		Health: hostmonitor.Health{Status: "ok"}}
	return e.Sink.Write(ctx, batch)
}

func boolValue(b bool) float64 {
	if b {
		return 1
	}
	return 0
}

// identifyAll logs in to devices that answer, look monitorable and are not yet authenticated. The pool
// itself backs off after every credential failed, so a locked-out device is not hammered each sweep.
// vCenters go first: their logins list the hosts they manage, which are then left to them.
func (e *Engine) identifyAll(ctx context.Context, summary *Summary) {
	if e.Identify == nil {
		return
	}
	var vcenters, others []Entry
	for _, entry := range e.Store.All() {
		if entry.Up && entry.Guess.Supported && !entry.Authenticated && !e.Skip[entry.IP] && len(e.attempts(entry)) > 0 {
			if entry.VSphere == vsphereVCenter {
				vcenters = append(vcenters, entry)
			} else {
				others = append(others, entry)
			}
		}
	}
	e.identifyEach(ctx, summary, vcenters)
	if e.AwaitVCenters != nil && slices.ContainsFunc(others, func(entry Entry) bool { return entry.VSphere == vsphereESXi }) {
		e.AwaitVCenters(ctx) // the monitored vCenters list their hosts before an ESXi host is logged in to
	}
	var pending []Entry
	for _, entry := range others {
		owner := ""
		if e.VCenterOwner != nil {
			owner = e.VCenterOwner(entry.IP)
		}
		if owner == "" {
			pending = append(pending, entry)
			continue
		}
		e.Store.Update(entry.IP, func(en *Entry, _ bool) { en.IdentifyCode = "vcenter_managed" })
		if entry.IdentifyCode != "vcenter_managed" {
			e.logger().Info("discovery_vcenter_managed", "address", entry.IP, "vcenter", owner)
		}
	}
	e.identifyEach(ctx, summary, pending)
}

func (e *Engine) identifyEach(ctx context.Context, summary *Summary, pending []Entry) {
	if len(pending) == 0 {
		return
	}
	jobs := make(chan Entry)
	var wg sync.WaitGroup
	var mu sync.Mutex
	for range min(max(e.IdentifyWorkers, 8), max(1, len(pending))) {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for entry := range jobs {
				ok := e.identify(ctx, entry)
				mu.Lock()
				if ok {
					summary.Authenticated++
				} else {
					summary.Unidentified++
				}
				mu.Unlock()
			}
		}()
	}
	for _, entry := range pending {
		select {
		case jobs <- entry:
		case <-ctx.Done():
		}
	}
	close(jobs)
	wg.Wait()
}

func (e *Engine) identify(ctx context.Context, entry Entry) bool {
	var result hostmonitor.Result
	var err error
	var tried []string
	attempts := e.attempts(entry)
	if len(attempts) == 0 {
		return false
	}
	for _, guess := range attempts {
		entry.Guess = guess
		tried = append(tried, guess.Transport)
		if result, err = e.identifyAs(ctx, &entry); ctx.Err() != nil || err == nil || len(result.Records) > 0 {
			break
		}
	}
	if err != nil && len(result.Records) == 0 || ctx.Err() != nil {
		code := hostmonitor.ClassifyCollectionError(err).Code // credentials_unavailable, trust_failed, unreachable, ...
		if err == nil {
			code = "no_data"
		}
		if ctx.Err() == nil {
			e.Store.Update(entry.IP, func(en *Entry, _ bool) { en.IdentifyCode = code })
			e.logger().Info("discovery_login_failed", "address", entry.IP, "code", code, "tried", strings.Join(tried, ","))
		}
		return false
	}
	target := e.candidate(entry)
	hostname, machineID := "", ""
	for _, record := range result.Records {
		// A vCenter's own record names it; its managed hosts, listed after it, are other devices.
		if name, _ := record.Attributes["hostname"].(string); name != "" || record.Attributes["kind"] == "vcenter" {
			hostname = name
			machineID, _ = record.Attributes["host_id"].(string)
			break
		}
	}
	winner := ""
	if order := transport.CredentialOrder(target); len(order) > 0 {
		winner = order[0]
	}
	e.Store.Update(entry.IP, func(en *Entry, _ bool) {
		en.Guess, en.Authenticated, en.Credential, en.Hostname, en.IdentifyCode, en.IdentifiedAt = entry.Guess, true, winner, hostname, "", e.now()
		en.MachineID, en.SNMPVersion = machineID, entry.SNMPVersion
		e.applyHint(en)
	})
	e.logger().Info("discovery_login_ok", "address", entry.IP, "os", entry.Guess.OS, "transport", entry.Guess.Transport, "credential", winner)
	return true
}

// attempts lists how to try to log in to a device, best guess first, leaving out what has no credentials
// and, for an excluded device, everything but SNMP. A Linux guess that only a bare OpenSSH banner supports
// is first asked over SNMP, which answers for what the device is; the SSH guess follows in case it really
// is Linux.
func (e *Engine) attempts(entry Entry) []Guess {
	guesses := []Guess{entry.Guess}
	if entry.Guess.MaybeNetwork {
		guesses = []Guess{{OS: "network", Transport: "snmp", Supported: true, Reason: "OpenSSH banner names no distribution and the device answered SNMP"}, entry.Guess}
	}
	excluded := hostmonitor.MatchesDevice(e.Exclude, entry.IP, entry.Hostname)
	return slices.DeleteFunc(guesses, func(g Guess) bool {
		return len(e.Credentials.For(g.Transport)) == 0 || excluded && g.Transport != "snmp"
	})
}

// identifyAs collects the system group from the entry as its guess says, trying SNMP v3 then v2c for
// snmp, and returns what the last attempt gave.
func (e *Engine) identifyAs(ctx context.Context, entry *Entry) (hostmonitor.Result, error) {
	versions := []string{""}
	if entry.Guess.Transport == "snmp" {
		versions = []string{"3", "2c"}
	}
	var result hostmonitor.Result
	var err error
	for _, version := range versions {
		entry.SNMPVersion = version
		attemptCtx, cancel := context.WithTimeout(ctx, 45*time.Second)
		group := hostmonitor.System
		if entry.Guess.Transport == "vsphere" {
			group = hostmonitor.Hypervisor
		}
		result, err = e.Identify.Collect(attemptCtx, hostmonitor.Request{Target: e.candidate(*entry), Group: group, MaxRecords: 16, MaxOutputBytes: 1 << 20})
		cancel()
		if (err == nil || len(result.Records) > 0) && ctx.Err() == nil {
			break
		}
	}
	return result, err
}

// candidate builds the monitoring target for a classified device, with the logins for its transport.
func (e *Engine) candidate(entry Entry) hostmonitor.Target {
	groups := slices.Clone(e.Config.Groups)
	if entry.Guess.Transport == "vsphere" {
		groups = nil // a vSphere endpoint has only the hypervisor group
	}
	return hostmonitor.Target{ID: entry.IP, Address: entry.IP, Class: entry.Guess.Class, OS: entry.Guess.OS, Transport: entry.Guess.Transport, Port: entry.Guess.Port,
		WinRM: e.WinRM.Settings(), CredentialRefs: slices.Clone(e.Credentials.For(entry.Guess.Transport)), Groups: groups, Labels: map[string]string{"discovered": "true"}, Options: hostmonitor.TargetOptions{SNMPVersion: entry.SNMPVersion},
		VSphereSkipVerify: entry.Guess.Transport == "vsphere" && e.VSphere.SkipVerify()}
}

// Targets returns the devices a credential logged in to, working credential first. They stay in the
// list while down, so monitoring resumes the moment the device comes back.
func (e *Engine) Targets() []hostmonitor.Target {
	out := []hostmonitor.Target{}
	for _, entry := range e.Store.All() {
		if !entry.Authenticated || e.Skip[entry.IP] || !entry.Guess.Supported {
			continue
		}
		target := e.candidate(entry)
		if entry.Hostname != "" {
			target.Labels["hostname"] = entry.Hostname
		}
		if entry.VM != "" {
			target.ID = hostmonitor.VCenterVMIDPrefix + entry.VM
			target.Labels[hostmonitor.OriginLabel] = hostmonitor.OriginVCenterVM
			if name, _, _ := strings.Cut(entry.VMHostname, "."); target.Labels["hostname"] == "" && name != "" {
				target.Labels["hostname"] = name
			}
			if len(entry.SecondaryIPs) > 0 {
				target.Labels["secondary_ips"] = strings.Join(entry.SecondaryIPs, ",")
			}
		}
		out = append(out, target)
	}
	return out
}

type targetsFile struct {
	Targets []hostmonitor.Target `json:"targets"`
}

// WriteTargets saves Targets to the targets file and reports whether it changed.
func (e *Engine) WriteTargets() (bool, error) {
	e.targetsMu.Lock()
	defer e.targetsMu.Unlock()
	data, err := json.MarshalIndent(targetsFile{Targets: e.Targets()}, "", "  ")
	if err != nil {
		return false, err
	}
	data = append(data, '\n')
	if old, err := os.ReadFile(e.Config.TargetsFile); err == nil && bytes.Equal(old, data) {
		return false, nil
	}
	return true, writeFileAtomic(e.Config.TargetsFile, data)
}

// LoadTargets reads a targets file written by WriteTargets. A missing file is no targets.
func LoadTargets(path string) ([]hostmonitor.Target, error) {
	data, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var file targetsFile
	if err = json.Unmarshal(data, &file); err != nil {
		return nil, fmt.Errorf("discovered targets %s: %w", path, err)
	}
	return file.Targets, nil
}

// ErrBusy means a discovery pass is already running.
var ErrBusy = errors.New("discovery is already running")

// Request asks Run for a full sweep now. It returns ErrBusy while any pass is running.
func (e *Engine) Request() error {
	e.passMu.Lock()
	defer e.passMu.Unlock()
	if e.cancelPass != nil {
		return ErrBusy
	}
	select {
	case e.request() <- struct{}{}:
	default:
	}
	return nil
}

// Cancel stops the running pass, if any, and waits up to wait for it to end. It reports whether
// nothing is running any more.
func (e *Engine) Cancel(wait time.Duration) bool {
	e.passMu.Lock()
	cancel, done := e.cancelPass, e.passDone
	select {
	case <-e.request(): // a queued request is cancelled too
	default:
	}
	e.passMu.Unlock()
	if cancel == nil {
		return true
	}
	cancel()
	select {
	case <-done:
		return true
	case <-time.After(wait):
		return false
	}
}

// Running reports whether a pass is in progress.
func (e *Engine) Running() bool {
	e.passMu.Lock()
	defer e.passMu.Unlock()
	return e.cancelPass != nil
}

// request returns the channel Request writes to; the caller holds passMu.
func (e *Engine) request() chan struct{} {
	if e.requested == nil {
		e.requested = make(chan struct{}, 1)
	}
	return e.requested
}

func (e *Engine) startPass(ctx context.Context) context.Context {
	pctx, cancel := context.WithCancel(ctx)
	e.passMu.Lock()
	e.cancelPass, e.passDone = cancel, make(chan struct{})
	e.passMu.Unlock()
	return pctx
}

func (e *Engine) endPass() {
	e.passMu.Lock()
	e.cancelPass()
	close(e.passDone)
	e.cancelPass = nil
	e.passMu.Unlock()
}

// Run keeps the loops going until ctx ends. changed is called after a pass that altered the targets
// file, so the caller can restart its runner with the new list. Request and Cancel steer it.
func (e *Engine) Run(ctx context.Context, changed func()) error {
	pass := func(name string, run func(context.Context) (Summary, error)) {
		pctx := e.startPass(ctx)
		defer e.endPass()
		summary, err := run(pctx)
		if err != nil && pctx.Err() == nil {
			e.logger().Error("discovery_"+name+"_failed", "error", err.Error())
		}
		e.logger().Info("discovery_"+name, "probed", summary.Probed, "alive", summary.Alive, "new", summary.New, "went_down", summary.WentDown,
			"came_up", summary.CameUp, "authenticated", summary.Authenticated, "unidentified", summary.Unidentified)
		if pctx.Err() != nil {
			return
		}
		if updated, err := e.WriteTargets(); err != nil {
			e.logger().Error("discovery_targets_write_failed", "error", err.Error())
		} else if updated && changed != nil {
			changed()
		}
	}
	e.passMu.Lock()
	requested := e.request()
	e.passMu.Unlock()
	pass("sweep", e.Sweep)
	sweep := time.NewTicker(time.Duration(e.Config.Interval))
	status := time.NewTicker(time.Duration(e.Config.StatusInterval))
	defer sweep.Stop()
	defer status.Stop()
	for {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-requested:
			pass("sweep", e.Sweep)
		case <-sweep.C:
			pass("sweep", e.Sweep)
		case <-status.C:
			pass("status", e.Status)
		}
	}
}
