package snmp

import (
	"context"
	"encoding/json"
	"errors"
	hostmonitor "github.com/Ceburu-Systems-Inc/ceburu-host-monitor"
	"github.com/Ceburu-Systems-Inc/ceburu-host-monitor/transport"
	"github.com/gosnmp/gosnmp"
	"net"
	"strings"
	"testing"
	"time"
)

type credentialSource struct{ c transport.Credential }

func (s credentialSource) Resolve(context.Context, string) (transport.Credential, error) {
	return s.c, nil
}
func TestClientRequiresProtectedCredentialsAndExplicitLegacyOptIn(t *testing.T) {
	c := New(credentialSource{transport.Credential{Username: "monitor", SNMPAuthPassword: "auth-password", SNMPPrivacyPassword: "private-password"}})
	target := hostmonitor.Target{ID: "device", OS: "network", Address: "192.0.2.1", Transport: "snmp", CredentialRefs: []string{"SNMP"}}
	v3 := transport.Credential{Username: "monitor", SNMPAuthPassword: "auth-password", SNMPPrivacyPassword: "private-password"}
	client, e := c.client(context.Background(), target, v3, false)
	if e != nil {
		t.Fatal(e)
	}
	if client.Version != gosnmp.Version3 || client.MsgFlags != gosnmp.AuthPriv {
		t.Fatal("v3 AuthPriv not default")
	}
	target.Options.SNMPVersion = "2c"
	c = New(credentialSource{transport.Credential{SNMPCommunity: "community"}})
	community := transport.Credential{SNMPCommunity: "community"}
	client, e = c.client(context.Background(), target, community, false)
	if e != nil || client.Version != gosnmp.Version2c {
		t.Fatal(e)
	}
	target.Options.SNMPVersion = "1"
	if _, e = c.client(context.Background(), target, community, false); e == nil {
		t.Fatal("unsupported version accepted")
	}
}
func TestDecodeUnknownValuesNotZeros(t *testing.T) {
	if _, ok := number(gosnmp.SnmpPDU{Type: gosnmp.NoSuchInstance}); ok {
		t.Fatal("missing counter became zero")
	}
	if n, ok := number(gosnmp.SnmpPDU{Type: gosnmp.Counter64, Value: uint64(42)}); !ok || n != 42 {
		t.Fatal("counter lost")
	}
}

// The fixture serves only loopback SNMPv2c packets; it never discovers devices.
func fixtureTarget(t *testing.T) hostmonitor.Target {
	t.Helper()
	conn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { conn.Close() })
	go func() {
		decoder := &gosnmp.GoSNMP{Version: gosnmp.Version2c, Community: "fixture"}
		buffer := make([]byte, 65536)
		for {
			n, peer, err := conn.ReadFromUDP(buffer)
			if err != nil {
				return
			}
			packet, err := decoder.SnmpDecodePacket(buffer[:n])
			if err != nil {
				t.Error(err)
				return
			}
			variables := []gosnmp.SnmpPDU{}
			if packet.PDUType == gosnmp.GetBulkRequest {
				variables = []gosnmp.SnmpPDU{
					{Name: ".1.3.6.1.2.1.2.2.1.1.1", Type: gosnmp.Integer, Value: 1},
					{Name: ".1.3.6.1.2.1.2.2.1.1.2", Type: gosnmp.Integer, Value: 2},
					{Name: ".1.3.6.1.2.1.2.2.1.1.2", Type: gosnmp.EndOfMibView},
				}
			} else {
				for _, pdu := range packet.Variables {
					response := gosnmp.SnmpPDU{Name: pdu.Name, Type: gosnmp.Counter32, Value: uint32(42)}
					switch {
					case pdu.Name == ".1.3.6.1.2.1.1.1.0":
						response.Type, response.Value = gosnmp.OctetString, []byte(strings.Repeat("d", 4096))
					case strings.HasPrefix(pdu.Name, ".1.3.6.1.2.1.2.2.1.2."):
						response.Type, response.Value = gosnmp.OctetString, []byte("interface-"+strings.Repeat("n", 100))
					case strings.HasPrefix(pdu.Name, ".1.3.6.1.2.1.2.2.1.6."):
						response.Type, response.Value = gosnmp.OctetString, []byte{0, 1, 2, 3, 4, 5}
					case strings.HasPrefix(pdu.Name, ".1.3.6.1.2.1.2.2.1.5."):
						response.Type, response.Value = gosnmp.Gauge32, uint32(4294967295)
					case strings.HasPrefix(pdu.Name, ".1.3.6.1.2.1.31.1.1.1.15."):
						response.Type, response.Value = gosnmp.Gauge32, uint32(10000)
					case strings.HasPrefix(pdu.Name, ".1.3.6.1.2.1.31.1.1.1.6."), strings.HasPrefix(pdu.Name, ".1.3.6.1.2.1.31.1.1.1.10."):
						response.Type, response.Value = gosnmp.NoSuchInstance, nil
					}
					variables = append(variables, response)
				}
			}
			packet.PDUType, packet.Variables = gosnmp.GetResponse, variables
			packet.Error, packet.ErrorIndex = gosnmp.NoError, 0
			data, err := packet.MarshalMsg()
			if err != nil {
				t.Error(err)
				return
			}
			if _, err = conn.WriteToUDP(data, peer); err != nil {
				return
			}
		}
	}()
	return hostmonitor.Target{ID: "fixture", Address: "127.0.0.1", Port: conn.LocalAddr().(*net.UDPAddr).Port, OS: "network", Transport: "snmp", CredentialRefs: []string{"fixture"}, Options: hostmonitor.TargetOptions{SNMPVersion: "2c"}}
}

func TestUDPCollectionHonorsOutputBudgetWithoutFalseRemovals(t *testing.T) {
	for _, test := range []struct {
		group  hostmonitor.Group
		budget int
	}{{hostmonitor.System, 256}, {hostmonitor.System, len(`{"records":[],"partial":true}`)}, {hostmonitor.Network, 1000}} {
		t.Run(string(test.group), func(t *testing.T) {
			collector := New(credentialSource{transport.Credential{SNMPCommunity: "fixture"}})
			ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
			defer cancel()
			result, err := collector.Collect(ctx, hostmonitor.Request{Target: fixtureTarget(t), Group: test.group, MaxRecords: 10, MaxOutputBytes: test.budget})
			if err != nil {
				t.Fatal(err)
			}
			encoded, err := json.Marshal(result)
			if err != nil {
				t.Fatal(err)
			}
			if !result.Partial || len(encoded) > test.budget {
				t.Fatalf("budget overflow must preserve previous rows: partial=%v bytes=%d budget=%d", result.Partial, len(encoded), test.budget)
			}
			if test.group == hostmonitor.Network && len(result.Records) != 1 {
				t.Fatalf("expected one complete interface within the budget, got %d", len(result.Records))
			}
		})
	}
}

func TestUDPInterfaceUsesHighSpeedAndLegacyCounterFallback(t *testing.T) {
	collector := New(credentialSource{transport.Credential{SNMPCommunity: "fixture"}})
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	result, err := collector.Collect(ctx, hostmonitor.Request{Target: fixtureTarget(t), Group: hostmonitor.Network, MaxRecords: 10, MaxOutputBytes: 65536})
	if err != nil {
		t.Fatal(err)
	}
	if len(result.Records) != 2 {
		t.Fatalf("interfaces: %d", len(result.Records))
	}
	if result.Partial {
		t.Fatal("supported legacy counters must not make interface inventory partial")
	}
	for _, record := range result.Records {
		if speed := record.Metrics["speed"]; speed.Value != 10000000000 || speed.Unit != "bit/s" || speed.Type != "gauge" {
			t.Fatalf("10G interface speed: %+v", speed)
		}
		for _, name := range []string{"received_bytes", "sent_bytes"} {
			if counter := record.Metrics[name]; counter.Value != 42 || counter.Unit != "By" || counter.Type != "counter" {
				t.Fatalf("legacy %s: %+v", name, counter)
			}
		}
	}
}

func TestV3SecurityLevelsAndProtocols(t *testing.T) {
	c := New(credentialSource{})
	target := hostmonitor.Target{ID: "device", Address: "192.0.2.1", Transport: "snmp", CredentialRefs: []string{"SNMP"}}
	base := transport.Credential{Username: "monitor", SNMPAuthPassword: "auth-password", SNMPPrivacyPassword: "private-password"}
	with := func(level, auth, priv string) transport.Credential {
		c := base
		c.SNMPSecurityLevel, c.SNMPAuthProtocol, c.SNMPPrivacyProtocol = level, auth, priv
		return c
	}
	for name, want := range map[string]struct {
		cred  transport.Credential
		flags gosnmp.SnmpV3MsgFlags
		auth  gosnmp.SnmpV3AuthProtocol
		priv  gosnmp.SnmpV3PrivProtocol
	}{
		"default":       {with("", "", ""), gosnmp.AuthPriv, gosnmp.SHA256, gosnmp.AES},
		"authNoPriv":    {with("auth-no-priv", "MD5", ""), gosnmp.AuthNoPriv, gosnmp.MD5, gosnmp.NoPriv},
		"noAuthNoPriv":  {transport.Credential{Username: "monitor", SNMPSecurityLevel: "noAuthNoPriv"}, gosnmp.NoAuthNoPriv, gosnmp.NoAuth, gosnmp.NoPriv},
		"sha512 aes256": {with("authPriv", "SHA512", "AES256"), gosnmp.AuthPriv, gosnmp.SHA512, gosnmp.AES256},
		"reeder":        {with("", "SHA", "aes-192r"), gosnmp.AuthPriv, gosnmp.SHA, gosnmp.AES192C},
		"des":           {with("", "", "DES"), gosnmp.AuthPriv, gosnmp.SHA256, gosnmp.DES},
	} {
		g, err := c.client(context.Background(), target, want.cred, false)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		usm := g.SecurityParameters.(*gosnmp.UsmSecurityParameters)
		if g.MsgFlags != want.flags || usm.AuthenticationProtocol != want.auth || usm.PrivacyProtocol != want.priv {
			t.Errorf("%s: flags %v auth %v priv %v", name, g.MsgFlags, usm.AuthenticationProtocol, usm.PrivacyProtocol)
		}
	}
	// A weaker level never comes from a typo, a missing passphrase or an unknown protocol.
	for name, cred := range map[string]transport.Credential{
		"unknown level":    with("authnopirv", "", ""),
		"unknown auth":     with("", "SHA3", ""),
		"unknown privacy":  with("", "", "3DES"),
		"short auth":       {Username: "monitor", SNMPAuthPassword: "short", SNMPPrivacyPassword: "private-password"},
		"short privacy":    {Username: "monitor", SNMPAuthPassword: "auth-password", SNMPPrivacyPassword: "short"},
		"authPriv no priv": {Username: "monitor", SNMPAuthPassword: "auth-password"},
		"no user":          {SNMPAuthPassword: "auth-password", SNMPPrivacyPassword: "private-password"},
	} {
		if _, err := c.client(context.Background(), target, cred, false); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
}

func TestKeyExtensionVariantsOnlyWhenTheyDiffer(t *testing.T) {
	for name, c := range map[string]struct {
		cred transport.Credential
		want bool
	}{
		"sha aes256":     {transport.Credential{SNMPAuthProtocol: "SHA", SNMPPrivacyProtocol: "AES256"}, true},
		"sha256 aes256":  {transport.Credential{SNMPAuthProtocol: "SHA256", SNMPPrivacyProtocol: "AES256"}, false}, // 32-byte digest fills a 32-byte key
		"default aes192": {transport.Credential{SNMPPrivacyProtocol: "AES192"}, false},
		"sha aes128":     {transport.Credential{SNMPAuthProtocol: "SHA", SNMPPrivacyProtocol: "AES"}, false},
		"authNoPriv":     {transport.Credential{SNMPSecurityLevel: "authNoPriv", SNMPAuthProtocol: "SHA", SNMPPrivacyProtocol: "AES256"}, false},
		"reeder named":   {transport.Credential{SNMPAuthProtocol: "MD5", SNMPPrivacyProtocol: "AES256R"}, true},
	} {
		if got := keyExtensionsDiffer(c.cred); got != c.want {
			t.Errorf("%s: %v", name, got)
		}
	}
	// The other scheme is the one tried second.
	cred := transport.Credential{Username: "u", SNMPAuthPassword: "auth-password", SNMPPrivacyPassword: "private-password", SNMPAuthProtocol: "SHA", SNMPPrivacyProtocol: "AES256"}
	_, usm, _ := usmFor(cred, true)
	if usm.PrivacyProtocol != gosnmp.AES256C {
		t.Fatalf("flipped to %v", usm.PrivacyProtocol)
	}
}

// A target may list communities and v3 users together; each attempt skips the other kind.
func TestMixedCommunityAndV3CredentialsAreSkippedByKind(t *testing.T) {
	c := New(credentialSource{})
	target := hostmonitor.Target{ID: "device", Address: "192.0.2.1", Transport: "snmp", CredentialRefs: []string{"C", "U"}}
	community := transport.Credential{SNMPCommunity: "public"}
	user := transport.Credential{Username: "monitor", SNMPAuthPassword: "auth-password", SNMPPrivacyPassword: "private-password"}
	if _, err := c.client(context.Background(), target, community, false); !errors.Is(err, transport.ErrCredentialMismatch) {
		t.Fatalf("v3 attempt with a community: %v", err)
	}
	if _, err := c.client(context.Background(), target, user, false); err != nil {
		t.Fatalf("v3 attempt with a user: %v", err)
	}
	target.Options.SNMPVersion = "2c"
	if _, err := c.client(context.Background(), target, user, false); !errors.Is(err, transport.ErrCredentialMismatch) {
		t.Fatalf("v2c attempt with a user: %v", err)
	}
	if _, err := c.client(context.Background(), target, community, false); err != nil {
		t.Fatalf("v2c attempt with a community: %v", err)
	}
}
