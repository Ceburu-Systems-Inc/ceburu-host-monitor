// Package inventory coordinates explicit discovery sources and merges their evidence.
package inventory

import (
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/go-ldap/ldap/v3"
	"github.com/google/uuid"

	hostmonitor "github.com/Ceburu-Systems-Inc/ceburu-host-monitor"
	"github.com/Ceburu-Systems-Inc/ceburu-host-monitor/asset"
	"github.com/Ceburu-Systems-Inc/ceburu-host-monitor/credtest"
	"github.com/Ceburu-Systems-Inc/ceburu-host-monitor/discovery"
	"github.com/Ceburu-Systems-Inc/ceburu-host-monitor/transport"
)

var ErrLimit = errors.New("inventory limit exceeded")
var ErrAmbiguous = errors.New("conflicting inventory identifiers")

type Diagnostic struct {
	Source  string `json:"source"`
	Code    string `json:"code"`
	Message string `json:"message"`
}

type Result struct {
	Assets      []asset.Asset     `json:"assets"`
	Checks      []credtest.Result `json:"checks,omitempty"`
	Diagnostics []Diagnostic      `json:"diagnostics,omitempty"`
	Partial     bool              `json:"partial"`
}

type Directory struct {
	ID            string
	Host          string
	Port          int
	CredentialRef string
	BaseDN        string
	StartTLS      bool
	PageSize      uint32
}

type Enrichment struct {
	Target      hostmonitor.Target
	AssetID     string
	Identifiers []asset.Identifier
	Groups      []hostmonitor.Group
}

type Plan struct {
	Namespace      string
	Anonymous      *discovery.ScanConfig
	Directories    []Directory
	Checks         []credtest.Request
	Enrichments    []Enrichment
	MaxAssets      int
	MaxRecords     int
	MaxOutputBytes int
	Workers        int
	Timeout        time.Duration
}

type Scanner struct {
	Discovery   *discovery.Scanner
	Credentials transport.Credentials
	Checker     *credtest.Checker
	Collectors  map[hostmonitor.Group]hostmonitor.Collector
	Registry    *discovery.Registry
}

func (s Scanner) Scan(ctx context.Context, plan Plan) (Result, error) {
	plan = plan.defaults()
	out := Result{Assets: []asset.Asset{}}
	if err := plan.validate(); err != nil {
		out.Partial = true
		return out, err
	}
	child, cancel := context.WithTimeout(ctx, plan.Timeout)
	defer cancel()
	if err := child.Err(); err != nil {
		out.Partial = true
		return out, err
	}
	observations := []asset.Asset{}
	var scanErr error
	add := func(rows []asset.Asset) {
		remaining := 65536 - len(observations)
		if len(rows) > remaining {
			rows = rows[:remaining]
			out.Partial = true
			scanErr = errors.Join(scanErr, ErrLimit)
		}
		observations = append(observations, rows...)
	}
	failed := func(source, code string, err error) {
		out.Partial = true
		scanErr = errors.Join(scanErr, err)
		out.Diagnostics = append(out.Diagnostics, Diagnostic{source, code, "Source did not complete; its successful observations are retained."})
	}
	if plan.Anonymous != nil {
		if s.Discovery == nil {
			failed("anonymous", "source_unavailable", errors.New("anonymous scanner not configured"))
		} else {
			config := *plan.Anonymous
			config.Namespace = plan.Namespace
			if config.MaxRecords == 0 || config.MaxRecords > plan.MaxAssets {
				config.MaxRecords = plan.MaxAssets
			}
			if config.MaxOutputBytes == 0 || config.MaxOutputBytes > plan.MaxOutputBytes {
				config.MaxOutputBytes = plan.MaxOutputBytes
			}
			if config.Timeout == 0 || config.Timeout > plan.Timeout {
				config.Timeout = plan.Timeout
			}
			result, err := s.Discovery.Scan(child, config)
			out.Partial = out.Partial || result.Partial
			for _, diagnostic := range result.Diagnostics {
				out.Diagnostics = append(out.Diagnostics, Diagnostic{"anonymous", diagnostic.Code, diagnostic.Message})
			}
			for _, observation := range result.Devices {
				add([]asset.Asset{anonymousAsset(observation)})
			}
			if err != nil {
				failed("anonymous", "scan_failed", err)
			}
		}
	}
	for _, source := range plan.Directories {
		rows, partial, err := s.directory(child, source, plan)
		add(rows)
		out.Partial = out.Partial || partial
		if err != nil {
			failed("ad:"+source.ID, "directory_failed", err)
		}
	}
	if len(plan.Checks) > 0 {
		if s.Checker == nil {
			failed("credentials", "source_unavailable", errors.New("credential checker not configured"))
		} else {
			out.Checks = make([]credtest.Result, len(plan.Checks))
			runJobs(child, plan.Workers, len(plan.Checks), func(i int) { out.Checks[i] = s.Checker.Check(child, plan.Checks[i]) })
			for _, check := range out.Checks {
				if check.Status != "success" {
					failed("credentials", "check_failed", errors.New("credential check did not pass"))
					break
				}
			}
		}
	}
	type job struct {
		enrichment Enrichment
		group      hostmonitor.Group
	}
	jobs := []job{}
	seen := map[string]bool{}
	for _, enrichment := range plan.Enrichments {
		for _, group := range enrichment.Groups {
			key, _ := json.Marshal(struct {
				Target      hostmonitor.Target
				AssetID     string
				Identifiers []asset.Identifier
				Group       hostmonitor.Group
			}{enrichment.Target, enrichment.AssetID, enrichment.Identifiers, group})
			if !seen[string(key)] {
				seen[string(key)] = true
				jobs = append(jobs, job{enrichment, group})
			}
		}
	}
	type outcome struct {
		row     asset.Asset
		partial bool
		err     error
	}
	outputs := make([]outcome, len(jobs))
	runJobs(child, plan.Workers, len(jobs), func(i int) {
		j := jobs[i]
		outputs[i].row, outputs[i].partial, outputs[i].err = s.enrich(child, j.enrichment, j.group, plan)
	})
	for i, result := range outputs {
		if result.row.ID != "" || len(result.row.Identifiers) > 0 || len(result.row.Addresses) > 0 || len(result.row.Hostnames) > 0 {
			add([]asset.Asset{result.row})
		}
		out.Partial = out.Partial || result.partial
		if result.err != nil {
			failed("monitor:"+jobs[i].enrichment.Target.ID+":"+string(jobs[i].group), "collection_failed", result.err)
		}
	}
	merged, err := MergeObservations(observations, s.Registry, plan.Namespace, plan.MaxAssets)
	out.Assets = merged.Assets
	out.Diagnostics = append(out.Diagnostics, merged.Diagnostics...)
	out.Partial = out.Partial || merged.Partial
	scanErr = errors.Join(scanErr, err, child.Err())
	if scanErr != nil {
		out.Partial = true
	}
	return out, scanErr
}

func (p Plan) defaults() Plan {
	if p.MaxAssets == 0 {
		p.MaxAssets = 4096
	}
	if p.MaxRecords == 0 {
		p.MaxRecords = 1024
	}
	if p.MaxOutputBytes == 0 {
		p.MaxOutputBytes = 8 << 20
	}
	if p.Workers == 0 {
		p.Workers = 8
	}
	if p.Timeout == 0 {
		p.Timeout = 2 * time.Minute
	}
	return p
}

func (p Plan) validate() error {
	if p.Namespace == "" || len(p.Namespace) > 128 || strings.ContainsAny(p.Namespace, "\x00\r\n") || p.MaxAssets < 1 || p.MaxAssets > 10000 || p.MaxRecords < 1 || p.MaxRecords > 10000 || p.MaxOutputBytes < 1024 || p.MaxOutputBytes > 64<<20 || p.Workers < 1 || p.Workers > 64 || p.Timeout < time.Millisecond || p.Timeout > 10*time.Minute || len(p.Directories) > 128 || len(p.Checks) > 5000 || len(p.Enrichments) > 10000 {
		return errors.New("invalid inventory plan or limits")
	}
	seen := map[string]bool{}
	for _, source := range p.Directories {
		if source.ID == "" || source.Host == "" || source.CredentialRef == "" || len(source.Host) > 256 || len(source.CredentialRef) > 256 || source.PageSize > 256 || source.Port < 0 || source.Port > 65535 || strings.ContainsAny(source.Host, " /\\@?#\x00\r\n") || strings.ContainsAny(source.BaseDN, "\x00\r\n") || len(source.BaseDN) > 4096 || seen[source.ID] {
			return errors.New("invalid or duplicate directory source")
		}
		seen[source.ID] = true
	}
	seen = map[string]bool{}
	for _, check := range p.Checks {
		if check.ID == "" || seen[check.ID] {
			return errors.New("credential check IDs must be unique")
		}
		seen[check.ID] = true
	}
	for _, enrichment := range p.Enrichments {
		if enrichment.Target.ID == "" || len(enrichment.Groups) == 0 || len(enrichment.Groups) > 2 || len(enrichment.Identifiers) > 64 {
			return errors.New("enrichment needs a target ID and bounded system/network groups")
		}
		for _, group := range enrichment.Groups {
			if group != hostmonitor.System && group != hostmonitor.Network {
				return errors.New("inventory enrichments support system/network groups")
			}
		}
	}
	return nil
}

func runJobs(ctx context.Context, workers, count int, run func(int)) {
	jobs := make(chan int)
	var wg sync.WaitGroup
	for i := 0; i < min(workers, count); i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for index := range jobs {
				run(index)
			}
		}()
	}
	for i := 0; i < count; i++ {
		select {
		case jobs <- i:
		case <-ctx.Done():
			for j := i; j < count; j++ {
				run(j)
			}
			close(jobs)
			wg.Wait()
			return
		}
	}
	close(jobs)
	wg.Wait()
}

func anonymousAsset(observation discovery.Observation) asset.Asset {
	device := observation.Device
	evidence := asset.Evidence{Source: "anonymous", Detail: device.DeviceType}
	row := asset.Asset{ID: observation.ID, IdentityStatus: "provisional", Addresses: []string{device.IP}, Class: asset.Normalize(device.DeviceType), ClassEvidence: evidence, OS: device.OSGuess, OSEvidence: asset.Evidence{Source: "anonymous", Detail: device.OSSource}, Sources: []string{"anonymous"}}
	if observation.Identity.ID != "" {
		row.ID = observation.Identity.ID
		row.IdentityStatus = "durable"
	}
	for _, name := range []string{device.Hostname, device.DNSName, device.NetBIOSName} {
		row.Hostnames = unique(row.Hostnames, name)
	}
	if device.MAC != "" {
		row.Identifiers = append(row.Identifiers, asset.Identifier{Kind: "mac", Value: device.MAC, Evidence: evidence})
	}
	if device.Manufacturer != "" && device.SerialNumber != "" {
		row.Identifiers = append(row.Identifiers, asset.Identifier{Kind: "serial", Value: device.SerialNumber, Namespace: device.Manufacturer, Evidence: evidence})
	}
	return row
}

func (s Scanner) directory(ctx context.Context, source Directory, plan Plan) ([]asset.Asset, bool, error) {
	if err := ctx.Err(); err != nil {
		return nil, true, err
	}
	if s.Credentials == nil {
		return nil, true, errors.New("directory credential provider required")
	}
	secret, err := s.Credentials.Resolve(ctx, source.CredentialRef)
	if err != nil {
		return nil, true, errors.New("directory credentials unavailable")
	}
	credential := credtest.NewCredential(map[string]string{"username": secret.Username, "password": secret.Password, "tls_ca_file": secret.TLSCAFile, "tls_cert_file": secret.TLSCertFile, "tls_key_file": secret.TLSKeyFile})
	request := credtest.Request{ID: source.ID, Kind: credtest.LDAP, Target: source.Host, Port: source.Port, CredentialRef: source.CredentialRef}
	if source.StartTLS {
		request.Options.AuthMethod = "starttls"
	}
	client, outcome := credtest.OpenLDAP(ctx, request, credential, int64(min(plan.MaxOutputBytes, 16<<20)))
	if client == nil {
		if err := ctx.Err(); err != nil {
			return nil, true, err
		}
		return nil, true, errors.New("directory connection failed: " + outcome.Code)
	}
	defer client.Close()
	return readDirectory(ctx, source, client, plan.MaxAssets)
}

func (s Scanner) enrich(ctx context.Context, enrichment Enrichment, group hostmonitor.Group, plan Plan) (row asset.Asset, partial bool, err error) {
	defer func() {
		if recover() != nil {
			err = errors.New("inventory collector panic")
			partial = true
		}
	}()
	if err = ctx.Err(); err != nil {
		return row, true, err
	}
	collector := s.Collectors[group]
	if collector == nil {
		return row, true, errors.New("inventory collector unavailable")
	}
	result, err := collector.Collect(ctx, hostmonitor.Request{Target: enrichment.Target, Group: group, MaxRecords: plan.MaxRecords, MaxOutputBytes: plan.MaxOutputBytes})
	if err != nil {
		return row, true, err
	}
	if err = ctx.Err(); err != nil {
		return row, true, err
	}
	data, err := json.Marshal(result)
	if err != nil || len(result.Records) > plan.MaxRecords || len(data) > plan.MaxOutputBytes {
		return row, true, ErrLimit
	}
	evidence := asset.Evidence{Source: "monitor:" + enrichment.Target.ID + ":" + string(group), Authenticated: true}
	row = asset.Asset{Class: asset.Unknown, Identifiers: append([]asset.Identifier(nil), enrichment.Identifiers...), Sources: []string{evidence.Source}}
	assetID := enrichment.AssetID
	if assetID == "" {
		assetID = enrichment.Target.ID
	}
	row.Identifiers = append(row.Identifiers, asset.Identifier{Kind: "asset_id", Value: assetID, Evidence: asset.Evidence{Source: "caller", Authenticated: true}})
	addAddress(&row, enrichment.Target.Address)
	for _, record := range result.Records {
		attrs := record.Attributes
		text := func(name string) string { value, _ := attrs[name].(string); return value }
		for _, name := range []string{"hostname", "dns_name"} {
			row.Hostnames = unique(row.Hostnames, text(name))
		}
		for _, name := range []string{"machine_uuid", "host_id", "ad_guid", "mac_address"} {
			kind := name
			if kind == "host_id" {
				kind = "machine_uuid"
			}
			if kind == "mac_address" {
				kind = "mac"
			}
			if value := text(name); value != "" {
				row.Identifiers = append(row.Identifiers, asset.Identifier{Kind: kind, Value: value, Evidence: evidence})
			}
		}
		if text("manufacturer") != "" && text("serial") != "" {
			row.Identifiers = append(row.Identifiers, asset.Identifier{Kind: "serial", Value: text("serial"), Namespace: text("manufacturer"), Evidence: evidence})
		}
		class := asset.Normalize(text("asset_class"))
		if class == asset.Unknown {
			class = asset.Normalize(text("device_type"))
		}
		if class == asset.Unknown && strings.Contains(strings.ToLower(text("os_name")), "server") {
			class = asset.Server
		}
		if classRank(class, evidence) > classRank(row.Class, row.ClassEvidence) {
			row.Class = class
			row.ClassEvidence = evidence
		}
		if value := text("os_name"); value != "" {
			row.OS = value
			row.OSEvidence = evidence
		} else if value := text("os"); value != "" && row.OS == "" {
			row.OS = value
			row.OSEvidence = evidence
		}
		if addresses, ok := attrs["addresses"]; ok {
			data, _ := json.Marshal(addresses)
			var plain []string
			var objects []struct {
				Addr string `json:"addr"`
			}
			if json.Unmarshal(data, &plain) == nil {
				for _, address := range plain {
					addAddress(&row, address)
				}
			} else if json.Unmarshal(data, &objects) == nil {
				for _, address := range objects {
					addAddress(&row, address.Addr)
				}
			}
		}
	}
	if len(row.Identifiers) > 64 {
		return row, true, ErrLimit
	}
	return row, result.Partial, nil
}

func addAddress(row *asset.Asset, value string) {
	address, err := netip.ParseAddr(value)
	if err != nil {
		if prefix, e := netip.ParsePrefix(value); e == nil {
			address = prefix.Addr()
		} else {
			row.Hostnames = unique(row.Hostnames, value)
			return
		}
	}
	if !address.IsUnspecified() && !address.IsLoopback() && !address.IsMulticast() {
		row.Addresses = unique(row.Addresses, address.String())
	}
}

type directorySearch interface {
	Search(*ldap.SearchRequest) (*ldap.SearchResult, error)
}

func readDirectory(ctx context.Context, source Directory, client directorySearch, maxAssets int) ([]asset.Asset, bool, error) {
	rows := []asset.Asset{}
	if maxAssets < 1 || maxAssets > 10000 || source.PageSize > 256 {
		return rows, true, ErrLimit
	}
	if err := ctx.Err(); err != nil {
		return rows, true, err
	}
	base := source.BaseDN
	if base == "" {
		root, err := client.Search(ldap.NewSearchRequest("", ldap.ScopeBaseObject, ldap.NeverDerefAliases, 1, 10, false, "(objectClass=*)", []string{"defaultNamingContext"}, nil))
		if err != nil {
			return rows, true, errors.New("directory RootDSE read failed")
		}
		if root == nil || len(root.Entries) != 1 {
			return rows, true, errors.New("invalid directory RootDSE")
		}
		base = root.Entries[0].GetAttributeValue("defaultNamingContext")
	}
	if _, err := ldap.ParseDN(base); err != nil || base == "" {
		return rows, true, errors.New("invalid directory base DN")
	}
	pageSize := source.PageSize
	if pageSize == 0 {
		pageSize = 256
	}
	pageSize = min(pageSize, uint32(maxAssets))
	cookie := []byte{}
	seen := map[string]bool{}
	var readErr error
	attributes := []string{"objectGUID", "objectSid", "dNSHostName", "name", "operatingSystem", "operatingSystemVersion", "userAccountControl"}
	for pages := 0; pages <= maxAssets; pages++ {
		if err := ctx.Err(); err != nil {
			return rows, true, errors.Join(readErr, err)
		}
		control := ldap.NewControlPaging(pageSize)
		control.SetCookie(cookie)
		response, err := client.Search(ldap.NewSearchRequest(base, ldap.ScopeWholeSubtree, ldap.NeverDerefAliases, maxAssets-len(rows)+1, 30, false, "(objectCategory=computer)", attributes, []ldap.Control{control}))
		if response != nil {
			if len(response.Referrals) > 0 {
				readErr = errors.Join(readErr, errors.New("directory referrals were not followed"))
			}
			for _, entry := range response.Entries {
				if len(rows) >= maxAssets {
					return rows, true, errors.Join(readErr, ErrLimit)
				}
				row, entryErr := directoryAsset(source.ID, entry)
				if entryErr != nil {
					readErr = errors.Join(readErr, entryErr)
					continue
				}
				rows = append(rows, row)
			}
		}
		if err != nil {
			return rows, true, errors.Join(readErr, errors.New("directory computer search failed"))
		}
		if response == nil {
			return rows, true, errors.Join(readErr, errors.New("invalid directory response"))
		}
		if err := ctx.Err(); err != nil {
			return rows, true, errors.Join(readErr, err)
		}
		paging, ok := ldap.FindControl(response.Controls, ldap.ControlTypePaging).(*ldap.ControlPaging)
		if !ok {
			return rows, true, errors.Join(readErr, errors.New("directory paging control missing"))
		}
		cookie = append([]byte(nil), paging.Cookie...)
		if len(cookie) == 0 {
			return rows, readErr != nil, readErr
		}
		if len(rows) >= maxAssets || len(cookie) > 4096 {
			return rows, true, errors.Join(readErr, ErrLimit)
		}
		if seen[string(cookie)] {
			return rows, true, errors.Join(readErr, errors.New("directory paging cookie repeated"))
		}
		seen[string(cookie)] = true
	}
	return rows, true, errors.Join(readErr, ErrLimit)
}

func directoryAsset(source string, entry *ldap.Entry) (asset.Asset, error) {
	row := asset.Asset{Class: asset.Unknown}
	if entry == nil {
		return row, errors.New("invalid directory computer")
	}
	guid := entry.GetRawAttributeValue("objectGUID")
	if len(guid) != 16 {
		return row, errors.New("invalid directory computer GUID")
	}
	canonical := append([]byte(nil), guid...)
	for _, pair := range [][2]int{{0, 3}, {1, 2}, {4, 5}, {6, 7}} {
		canonical[pair[0]], canonical[pair[1]] = canonical[pair[1]], canonical[pair[0]]
	}
	parsed, err := uuid.FromBytes(canonical)
	if err != nil || parsed == uuid.Nil {
		return row, errors.New("invalid directory computer GUID")
	}
	uac, err := strconv.ParseUint(entry.GetAttributeValue("userAccountControl"), 10, 32)
	if err != nil {
		return row, errors.New("invalid directory computer account flags")
	}
	evidence := asset.Evidence{Source: "ad:" + source, Authenticated: true, Detail: "computer object; userAccountControl=" + strconv.FormatUint(uac, 10)}
	row.Identifiers = []asset.Identifier{{Kind: "ad_guid", Value: parsed.String(), Evidence: evidence}}
	if raw := entry.GetRawAttributeValue("objectSid"); len(raw) > 0 {
		if len(raw) < 8 || raw[0] != 1 || raw[1] > 15 || len(raw) != 8+4*int(raw[1]) {
			return row, errors.New("invalid directory computer SID")
		}
		authority := uint64(0)
		for _, value := range raw[2:8] {
			authority = authority<<8 | uint64(value)
		}
		sid := fmt.Sprintf("S-1-%d", authority)
		for i := 0; i < int(raw[1]); i++ {
			sid += "-" + strconv.FormatUint(uint64(binary.LittleEndian.Uint32(raw[8+4*i:])), 10)
		}
		row.Identifiers = append(row.Identifiers, asset.Identifier{Kind: "ad_sid", Value: sid, Evidence: evidence})
	}
	for _, attribute := range []string{"dNSHostName", "name", "operatingSystem", "operatingSystemVersion"} {
		value := entry.GetAttributeValue(attribute)
		if len(value) > 4096 || strings.ContainsAny(value, "\x00\r\n") {
			return row, errors.New("invalid directory computer attribute")
		}
	}
	row.Hostnames = unique(row.Hostnames, entry.GetAttributeValue("dNSHostName"))
	row.Hostnames = unique(row.Hostnames, entry.GetAttributeValue("name"))
	row.OS = strings.TrimSpace(entry.GetAttributeValue("operatingSystem") + " " + entry.GetAttributeValue("operatingSystemVersion"))
	row.OSEvidence = evidence
	if uac&8192 != 0 {
		row.Class = asset.DomainController
	} else if strings.Contains(strings.ToLower(row.OS), "server") {
		row.Class = asset.Server
	} else if strings.Contains(strings.ToLower(row.OS), "windows") {
		row.Class = asset.Workstation
	}
	row.ClassEvidence = evidence
	row.Sources = []string{evidence.Source}
	return row, nil
}
