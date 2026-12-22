package hostmonitor

import (
	"context"
	"encoding/json"
	"maps"
	"os"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Ceburu-Systems-Inc/ceburu-host-monitor/asset"
)

func testConfig() Config {
	c := DefaultConfig()
	c.CollectorID = "test"
	c.Targets = []Target{{ID: "one", OS: "linux", Transport: "local", Groups: []Group{Services}}}
	return c
}

func TestDisabledGroupsOnStandaloneRunner(t *testing.T) {
	c := testConfig()
	c.DisabledGroups = []Group{Services}
	target := &c.Targets[0]
	target.Transport = "winrm"
	target.OS = "windows"
	target.Groups = []Group{Services, LDAPResponse, DNSResponse}
	target.DisabledGroups = []Group{LDAPResponse}
	target.Intervals = map[Group]Duration{LDAPResponse: Duration(time.Minute)}
	sink := SinkFunc(func(context.Context, Batch) error { return nil })
	calls := 0
	collector := CollectorFunc(func(context.Context, Request) (Result, error) {
		calls++
		return Result{}, nil
	})
	for _, want := range []int{1, 0} {
		r, err := New(c, map[Group]Collector{DNSResponse: collector}, sink)
		if err != nil {
			t.Fatal(err)
		}
		calls = 0
		if err := r.RunOnce(context.Background()); err != nil || calls != want || len(r.Status()) != want {
			t.Fatalf("expected %d active checks, got %d calls and %d statuses: %v", want, calls, len(r.Status()), err)
		}
		target.DisabledGroups = append(target.DisabledGroups, DNSResponse)
	}
	if err := c.Validate(); err == nil {
		t.Fatal("duplicate disabled group accepted")
	}
	c.Targets[0].DisabledGroups = []Group{"unknown"}
	if err := c.Validate(); err == nil {
		t.Fatal("unknown disabled group accepted")
	}
}

func TestConfigRejectsUnsafeAndAmbiguousTargets(t *testing.T) {
	cases := map[string]func(*Config){
		"duplicate identity":     func(c *Config) { c.Targets = append(c.Targets, c.Targets[0]) },
		"zero interval":          func(c *Config) { s := c.Schedules[Services]; s.Interval = 0; c.Schedules[Services] = s },
		"negative concurrency":   func(c *Config) { c.Limits.Workers = -1 },
		"unknown protocol":       func(c *Config) { c.Targets[0].Transport = "magic" },
		"unknown class":          func(c *Config) { c.Targets[0].Class = "magic" },
		"remote address missing": func(c *Config) { c.Targets[0].Transport = "ssh" },
		"bad group":              func(c *Config) { c.Targets[0].Groups = []Group{"bogus"} },
		"duplicate group":        func(c *Config) { c.Targets[0].Groups = []Group{Services, Services} },
		"negative override":      func(c *Config) { c.Targets[0].Intervals = map[Group]Duration{Services: -1} },
	}
	for name, change := range cases {
		t.Run(name, func(t *testing.T) {
			c := testConfig()
			change(&c)
			if err := c.Validate(); err == nil {
				t.Fatal("accepted invalid config")
			}
		})
	}
}

func TestDurationAndStrictConfig(t *testing.T) {
	var d Duration
	if err := json.Unmarshal([]byte(`"30s"`), &d); err != nil || time.Duration(d) != 30*time.Second {
		t.Fatalf("duration %v %v", d, err)
	}
	for _, v := range []string{`30`, `"0s"`, `"forever"`} {
		if json.Unmarshal([]byte(v), &d) == nil {
			t.Fatalf("accepted %s", v)
		}
	}
	if _, err := LoadConfig(strings.NewReader(`{"collector_id":"x","typo":true}`)); err == nil {
		t.Fatal("unknown field ignored")
	}
	if _, err := LoadConfig(strings.NewReader(`{} {}`)); err == nil {
		t.Fatal("trailing JSON ignored")
	}
}

func TestDefaultConfigHasIndependentSchedules(t *testing.T) {
	c := testConfig()
	if err := c.Validate(); err != nil {
		t.Fatal(err)
	}
	if c.Schedules[System].Interval >= c.Schedules[Hypervisor].Interval {
		t.Fatal("expensive inventory not slowed")
	}
	if c.Limits.Workers > 32 || c.Limits.MaxRecords > 10000 {
		t.Fatal("defaults too heavy")
	}
}

func TestConfigCannotHideTrailingDataBeyondReadLimit(t *testing.T) {
	input := "{}" + strings.Repeat(" ", 16<<20) + "garbage"
	if _, err := LoadConfig(strings.NewReader(input)); err == nil {
		t.Fatal("oversized config accepted")
	}
}

func TestYAMLConfigMatchesTypedConfig(t *testing.T) {
	source := `collector_id: typed-agent
targets:
  - id: device-one
    os: linux
    transport: local
    groups: [system, services, files]
    intervals:
      system: 30s
      services: 5m
      files: 1h
state_path: state/host.yaml-state.json
`
	got, err := LoadConfig(strings.NewReader(source))
	if err != nil {
		t.Fatal(err)
	}
	want := DefaultConfig()
	want.CollectorID = "typed-agent"
	want.StatePath = "state/host.yaml-state.json"
	want.Targets = []Target{{ID: "device-one", OS: "linux", Transport: "local", Groups: []Group{System, Services, Files}, Intervals: map[Group]Duration{System: Duration(30 * time.Second), Services: Duration(5 * time.Minute), Files: Duration(time.Hour)}}}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("YAML defaults differ from typed Config: got %+v", got)
	}
}

func TestYAMLConfigRejectsUnsafeOrInvalidValues(t *testing.T) {
	base := "collector_id: agent\ntargets:\n  - id: host\n    os: linux\n    transport: local\n    groups: [system]\n"
	for name, source := range map[string]string{
		"unknown":          base + "mistyped: true\n",
		"duplicate":        base + "collector_id: override\n",
		"multidoc":         base + "---\ncollector_id: second\n",
		"alias":            "collector_id: &identity agent\ntargets: *identity\n",
		"numeric duration": base + "state_save_interval: 30\n",
		"bad type":         base + "limits: [one, two]\n",
		"invalid duration": base + "state_save_interval: 0s\n",
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := LoadConfig(strings.NewReader(source)); err == nil {
				t.Fatal("accepted invalid YAML config")
			}
		})
	}
}

func TestConfigCanLowerGlobalWorkersWithDefaultProtocolLimits(t *testing.T) {
	typed := testConfig()
	typed.Limits.Workers = 2
	if err := typed.Validate(); err != nil {
		t.Fatalf("typed global worker override: %v", err)
	}
	source := "collector_id: agent\ntargets:\n  - id: host\n    os: linux\n    transport: local\n    groups: [system]\nlimits:\n  workers: 2\n"
	decoded, err := LoadConfig(strings.NewReader(source))
	if err != nil {
		t.Fatal(err)
	}
	if decoded.Limits.Workers != 2 || decoded.Limits.ProtocolWorkers["ssh"] != 8 {
		t.Fatalf("defaults not preserved: %+v", decoded.Limits)
	}
	for _, limit := range []int{0, -1, 257} {
		typed.Limits.ProtocolWorkers["ssh"] = limit
		if typed.Validate() == nil {
			t.Fatalf("accepted protocol limit %d", limit)
		}
	}
}

func TestExampleYAMLConfigsLoadWithoutCollection(t *testing.T) {
	for _, path := range []string{"config.example.yaml"} {
		t.Run(path, func(t *testing.T) {
			file, err := os.Open(path)
			if err != nil {
				t.Fatal(err)
			}
			defer file.Close()
			cfg, err := LoadConfig(file)
			if err != nil {
				t.Fatal(err)
			}
			for index, target := range cfg.Targets {
				if target.Transport == "local" {
					cfg.Targets[index].OS = "windows"
					if err := cfg.Validate(); err != nil {
						t.Fatalf("Windows local variant: %v", err)
					}
				}
			}
		})
	}
}

func TestPartialScheduleOverrideKeepsDefaults(t *testing.T) {
	cfg, err := LoadConfig(strings.NewReader(`collector_id: c
targets: [{id: h, os: linux, transport: local}]
schedules:
  services: {interval: 2m}
`))
	if err != nil {
		t.Fatal(err)
	}
	s := cfg.Schedules[Services]
	if s.Interval != Duration(2*time.Minute) || s.Timeout != DefaultConfig().Schedules[Services].Timeout || !s.ChangesOnly {
		t.Fatalf("override lost defaults: %+v", s)
	}
}

func TestOutputYAMLAndExplicitHTTP(t *testing.T) {
	yaml := `collector_id: c
targets: [{id: h, os: linux, transport: local}]
output: {endpoint: "https://otel.example.test:4318", format: otlp_protobuf, max_wire_bytes: 262144}
`
	cfg, err := LoadConfig(strings.NewReader(yaml))
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Output.Format != "otlp_protobuf" || !cfg.Output.Gzip || cfg.Output.MaxItems != 200 || cfg.Output.MaxWireBytes != 262144 {
		t.Fatalf("YAML options: %+v", cfg.Output)
	}
	for _, format := range []string{"json", "otlp_json", "otlp_protobuf"} {
		output := DefaultOutputConfig()
		output.Format = format
		output.Endpoint = "http://collector.example.test:4318"
		if _, err = NormalizeOutputConfig(output); err == nil {
			t.Fatal("HTTP was implicit")
		}
		output.AllowHTTP = true
		if _, err = NormalizeOutputConfig(output); err != nil {
			t.Fatal(err)
		}
	}
}

func TestOutputRejectsInvalidFormatsLimitsAndInlineCredentials(t *testing.T) {
	for _, mutate := range []func(*OutputConfig){
		func(c *OutputConfig) { c.Format = "made_up" },
		func(c *OutputConfig) { c.MaxItems = -1 },
		func(c *OutputConfig) { c.MaxWireBytes = 255 },
		func(c *OutputConfig) { c.MaxPayloadBytes = 65 << 20 },
		func(c *OutputConfig) { c.MaxResponseBytes = 5 << 20 },
		func(c *OutputConfig) { c.MaxInFlight = 33 },
		func(c *OutputConfig) { c.Endpoint = "https://user:secret@example.test" },
		func(c *OutputConfig) { c.Endpoint = "https://example.test?token=secret" },
	} {
		c := DefaultOutputConfig()
		mutate(&c)
		if _, err := NormalizeOutputConfig(c); err == nil {
			t.Fatalf("invalid output accepted: %+v", c)
		}
	}
	base := "collector_id: test\ntargets: [{id: test, os: linux, transport: local, groups: [system]}]\noutput:\n  password: secret\n"
	if _, err := LoadConfig(strings.NewReader(base)); err == nil {
		t.Fatal("inline secret accepted")
	}
}

func TestDiscoveryValidation(t *testing.T) {
	base := func() Config {
		c := DefaultConfig()
		c.CollectorID = "c"
		c.Discovery.Enabled, c.Discovery.Ranges = true, []string{"192.0.2.0/24"}
		return c
	}
	if err := base().Validate(); err != nil {
		t.Fatalf("discovery alone needs no targets: %v", err)
	}
	for name, edit := range map[string]func(*Config){
		"no ranges":        func(c *Config) { c.Discovery.Ranges = nil },
		"duplicate port":   func(c *Config) { c.Discovery.Ports = []int{22, 22} },
		"zero down_after":  func(c *Config) { c.Discovery.DownAfter = 0 },
		"duplicate cred":   func(c *Config) { c.Credentials.Linux = []string{"A", "A"} },
		"too many workers": func(c *Config) { c.Discovery.Workers = 5000 },
	} {
		c := base()
		edit(&c)
		if c.Validate() == nil {
			t.Errorf("%s accepted", name)
		}
	}
	off := base()
	off.Discovery.Enabled = false
	if off.Validate() == nil {
		t.Fatal("no targets and no discovery must still be rejected")
	}
}

func TestCredentialsByTransport(t *testing.T) {
	c := DefaultConfig()
	c.CollectorID = "c"
	c.Credentials = CredentialPools{Windows: []string{"W"}, Linux: []string{"L1", "L2"}, SNMP: []string{"S"}, VSphere: []string{"V"}, LDAP: []string{"D"}}
	for transport, want := range map[string][]string{"winrm": {"W"}, "wmi": {"W"}, "ssh": {"L1", "L2"}, "snmp": {"S"}, "vsphere": {"V"}, "local": nil} {
		if got := c.Bind(Target{Transport: transport}).CredentialRefs; !slices.Equal(got, want) {
			t.Errorf("%s: %v, want %v", transport, got, want)
		}
	}
	if got := c.Bind(Target{Transport: "winrm", Options: TargetOptions{LDAP: &LDAPOptions{Host: "h"}}}).Options.LDAP.CredentialRefs; !slices.Equal(got, []string{"D"}) {
		t.Errorf("ldap: %v", got)
	}
	c.Targets = []Target{{ID: "a", OS: "linux", Transport: "ssh", Address: "192.0.2.1"}}
	if err := c.Validate(); err != nil {
		t.Fatal(err)
	}
	c.Credentials.Linux = nil
	if err := c.Validate(); err == nil || !strings.Contains(err.Error(), "credentials.linux") {
		t.Fatalf("a remote target without a list for its transport must fail, naming it: %v", err)
	}
}

func TestOldCredentialKeysRejected(t *testing.T) {
	for _, doc := range []string{
		"collector_id: c\ntargets: [{id: a, os: linux, transport: ssh, address: 192.0.2.1, credential_ref: X}]\n",
		"collector_id: c\ntargets: [{id: a, os: linux, transport: ssh, address: 192.0.2.1, credential_refs: [X]}]\n",
		"collector_id: c\ndiscovery: {enabled: true, ranges: [192.0.2.0/24], credential_refs: [X]}\n",
	} {
		if _, err := LoadConfig(strings.NewReader(doc)); err == nil {
			t.Errorf("accepted: %s", doc)
		}
	}
}

func TestWinRMBlockBindsToWinRMTargetsOnly(t *testing.T) {
	c := DefaultConfig()
	if got := c.Bind(Target{Transport: "winrm"}).WinRM; got != (WinRMSettings{}) {
		t.Errorf("default must be https, verified: %+v", got)
	}
	c.WinRM = WinRMConfig{UseSSL: false}
	if got := c.Bind(Target{Transport: "winrm"}).WinRM; !got.HTTP {
		t.Errorf("use_ssl false: %+v", got)
	}
	if got := c.Bind(Target{Transport: "ssh"}).WinRM; got != (WinRMSettings{}) {
		t.Errorf("other transports are untouched: %+v", got)
	}
	c.WinRM = WinRMConfig{UseSSL: true, CertificateValidation: "none"}
	if got := c.Bind(Target{Transport: "winrm"}).WinRM; !got.SkipVerify || got.HTTP {
		t.Errorf("certificate_validation none: %+v", got)
	}
	c.WinRM.CertificateValidation = "maybe"
	c.CollectorID, c.Targets = "c", []Target{{ID: "a", OS: "windows", Transport: "winrm", Address: "h"}}
	c.Credentials.Windows = []string{"W"}
	if c.Validate() == nil {
		t.Error("an unknown certificate_validation was accepted")
	}
}

func TestPingJoinsSNMPDevicesOnlyByDefault(t *testing.T) {
	c := testConfig()
	snmp := Target{ID: "sw", OS: "network", Transport: "snmp", Address: "192.0.2.1"}
	linux := Target{ID: "host", OS: "linux", Transport: "local"}
	if got := c.GroupsForTarget(snmp); !slices.Equal(got, []Group{System, Storage, Network, Ping}) {
		t.Fatalf("snmp groups: %v", got)
	}
	if slices.Contains(c.GroupsForTarget(linux), Ping) {
		t.Fatal("ping must be opt-in for host targets")
	}
	if Ping.UsesHostTransport() {
		t.Fatal("ping needs no host session")
	}
	c.Targets = []Target{{ID: "gw", OS: "network", Transport: "ssh", Address: "192.0.2.2", Groups: []Group{Ping}}}
	if err := c.Validate(); err != nil {
		t.Fatalf("ping-only target needs no credentials: %v", err)
	}
}

func TestVSphereCertificateValidation(t *testing.T) {
	c := DefaultConfig()
	if c.Bind(Target{Transport: "vsphere"}).VSphereSkipVerify {
		t.Fatal("certificates must be verified by default")
	}
	c.VSphere.CertificateValidation = "none"
	if !c.Bind(Target{Transport: "vsphere"}).VSphereSkipVerify || c.Bind(Target{Transport: "winrm"}).VSphereSkipVerify {
		t.Fatal("none must reach vsphere targets only")
	}
	c.VSphere.CertificateValidation = "off"
	if c.VSphere.validate() == nil {
		t.Fatal("an unknown certificate_validation must be rejected")
	}
}

func TestVSpherePeersAreTheOtherPossibleVCenters(t *testing.T) {
	c := DefaultConfig()
	c.ExcludeDevices = []string{"10.0.0.9"}
	c.Targets = []Target{{ID: "esx", Transport: "vsphere", Class: asset.Hypervisor, Address: "10.0.0.4"}, {ID: "vc", Transport: "vsphere", Address: "10.0.0.3"},
		{ID: "unknown", Transport: "vsphere", Address: "10.0.0.5"}, {ID: "old", Transport: "vsphere", Address: "10.0.0.9"}, {ID: "win", Transport: "winrm", Address: "10.0.0.6"}}
	if peers := c.Bind(c.Targets[1]).VSpherePeers; strings.Join(peers, ",") != "unknown" {
		t.Fatalf("peers of a vCenter %v", peers)
	}
	if peers := c.Bind(c.Targets[0]).VSpherePeers; strings.Join(peers, ",") != "vc,unknown" {
		t.Fatalf("peers of an ESXi host %v", peers)
	}
}

func TestAddressHostStripsSchemePortAndPath(t *testing.T) {
	for in, want := range map[string]string{"10.0.0.7": "10.0.0.7", "10.0.0.7:443": "10.0.0.7", "https://esx1.local/sdk": "esx1.local", "https://esx1.local:8443": "esx1.local", "esx1.local": "esx1.local"} {
		if got := AddressHost(in); got != want {
			t.Errorf("%q -> %q, want %q", in, got, want)
		}
	}
}

func TestLocalVCenterReusesConfiguredTargets(t *testing.T) {
	fakeLocalVCenter(t, LocalAppliance{Endpoint: "vcsa.lab", Names: []string{"10.0.0.8", "localhost", "vcsa.lab"}}, true)
	c := vsphereConfig(Target{ID: "vc", Address: "https://10.0.0.8/sdk", Class: asset.Hypervisor, Labels: map[string]string{"site": "dc"}}, Target{ID: "esx", Address: "10.0.0.4"})
	c.Targets = append(c.Targets, Target{ID: "me", OS: "linux", Transport: "local", Labels: map[string]string{"owner": "ops"}})
	got := c.WithLocalVCenter().Targets
	if len(got) != 3 {
		t.Fatalf("targets added beside the configured ones: %+v", got)
	}
	want := map[string]string{"site": "dc", "owner": "ops"}
	if vc := got[0]; !vc.IsLocalVCenter() || vc.Class != asset.VirtualizationManager || !maps.Equal(vc.Labels, want) {
		t.Fatalf("vCenter %+v", vc)
	}
	if esx := c.WithLocalVCenter().Bind(got[1]); esx.Resource != "" || !slices.Equal(esx.VSpherePeers, []string{"vc"}) {
		t.Fatalf("ESXi target %+v: it must wait for the appliance's vCenter", esx)
	}
	if me := got[2]; me.Resource != "vc" || me.Address != "10.0.0.8" || !maps.Equal(me.Labels, want) || me.Options.Hypervisor != HypervisorVCenterAppliance {
		t.Fatalf("appliance OS target %+v", me)
	}
	if c.Targets[0].Resource != "" || len(c.Targets[2].Labels) != 1 {
		t.Fatal("the caller's config was changed")
	}

	c.Targets[0].Address, c.ExcludeDevices = "10.0.0.8", []string{"10.0.0.8"}
	if excluded := c.WithLocalVCenter().Targets; excluded[0].Resource != "" || excluded[2].Resource != "" {
		t.Fatalf("an excluded vCenter was monitored as the appliance: %+v", excluded)
	}

	fakeLocalVCenter(t, LocalAppliance{}, false)
	plain := DefaultConfig()
	plain.CollectorID = "test"
	plain.Targets = []Target{{ID: "me", OS: "linux", Transport: "local"}}
	if got := plain.WithLocalVCenter().Targets; len(got) != 1 || got[0].Resource != "" || got[0].Class != "" {
		t.Fatalf("a machine that is no appliance changed: %+v", got)
	}
	plain.Targets = nil
	if plain.Validate() == nil {
		t.Fatal("a config without targets is accepted on a machine that is no appliance")
	}
}
