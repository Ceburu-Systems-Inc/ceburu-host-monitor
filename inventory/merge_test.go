package inventory

import (
	"errors"
	"path/filepath"
	"testing"

	"github.com/Ceburu-Systems-Inc/ceburu-host-monitor/asset"
	"github.com/Ceburu-Systems-Inc/ceburu-host-monitor/discovery"
)

func id(kind, value string, authenticated bool) asset.Identifier {
	return asset.Identifier{Kind: kind, Value: value, Evidence: asset.Evidence{Source: "fixture", Authenticated: authenticated}}
}

func TestMergeAnonymousDirectoryAndAuthenticatedEvidence(t *testing.T) {
	registry, _ := discovery.OpenRegistry(filepath.Join(t.TempDir(), "registry.json"), 10)
	rows := []asset.Asset{
		{Addresses: []string{"192.0.2.4"}, Identifiers: []asset.Identifier{id("mac", "00:11:22:33:44:55", false)}, Class: asset.Workstation, ClassEvidence: asset.Evidence{Source: "anonymous"}},
		{Hostnames: []string{"dc.example.test"}, Identifiers: []asset.Identifier{id("ad_guid", "00112233-4455-6677-8899-aabbccddeeff", true)}, Class: asset.DomainController, ClassEvidence: asset.Evidence{Source: "ad", Authenticated: true}},
		{Identifiers: []asset.Identifier{id("ad_guid", "00112233-4455-6677-8899-aabbccddeeff", true), id("mac", "00:11:22:33:44:55", true)}, Class: asset.Server, ClassEvidence: asset.Evidence{Source: "system", Authenticated: true}},
	}
	result, err := MergeObservations(rows, registry, "site", 10)
	if err != nil || len(result.Assets) != 1 {
		t.Fatalf("merge: %+v %v", result, err)
	}
	got := result.Assets[0]
	if got.ID == "" || got.IdentityStatus != "durable" || got.Class != asset.DomainController || !got.ClassEvidence.Authenticated {
		t.Fatalf("lost identity/class: %+v", got)
	}
	reordered, err := MergeObservations([]asset.Asset{rows[2], rows[1], rows[0]}, registry, "site", 10)
	if err != nil || len(reordered.Assets) != 1 || reordered.Assets[0].ID != got.ID || reordered.Assets[0].Class != asset.DomainController {
		t.Fatalf("unstable merge: %+v %v", reordered, err)
	}
}

func TestMergeNeverUsesIPOrHostnameAsDurableIdentity(t *testing.T) {
	rows := []asset.Asset{{Addresses: []string{"192.0.2.1"}, Hostnames: []string{"same"}}, {Addresses: []string{"192.0.2.1"}, Hostnames: []string{"same"}}}
	result, err := MergeObservations(rows, nil, "site", 10)
	if err != nil || len(result.Assets) != 2 || len(result.Diagnostics) == 0 {
		t.Fatalf("weak matches merged: %+v %v", result, err)
	}
	if result.Assets[0].ID == "" || result.Assets[0].ID == result.Assets[1].ID || result.Assets[0].IdentityStatus != "provisional" {
		t.Fatalf("provisional IDs: %+v", result.Assets)
	}
}

func TestSharedMACDoesNotMergeDifferentVMs(t *testing.T) {
	rows := []asset.Asset{
		{Identifiers: []asset.Identifier{id("machine_uuid", "00112233-4455-6677-8899-aabbccddeeff", true), id("mac", "00:11:22:33:44:55", true)}},
		{Identifiers: []asset.Identifier{id("machine_uuid", "11112233-4455-6677-8899-aabbccddeeff", true), id("mac", "00:11:22:33:44:55", true)}},
		{Identifiers: []asset.Identifier{id("mac", "00:11:22:33:44:55", false)}},
	}
	result, err := MergeObservations(rows, nil, "site", 10)
	if !errors.Is(err, ErrAmbiguous) || len(result.Assets) != 3 || !result.Partial {
		t.Fatalf("VMs merged: %+v %v", result, err)
	}
}

func TestMergeCapsAndUntrustedClaims(t *testing.T) {
	rows := []asset.Asset{{Identifiers: []asset.Identifier{id("asset_id", "claimed", false)}}, {Identifiers: []asset.Identifier{id("asset_id", "claimed", false)}}}
	result, err := MergeObservations(rows, nil, "site", 10)
	if err != nil || len(result.Assets) != 2 {
		t.Fatalf("untrusted claims merged: %+v %v", result, err)
	}
	result, err = MergeObservations(rows, nil, "site", 1)
	if !errors.Is(err, ErrLimit) {
		t.Fatal("asset capacity ignored")
	}
	if len(result.Assets) != 1 || result.Assets[0].ID == "" {
		t.Fatal("partial results need valid provisional IDs")
	}
}

func TestInvalidObservationDoesNotDiscardValidSources(t *testing.T) {
	result, err := MergeObservations([]asset.Asset{{Hostnames: []string{"valid"}}, {Hostnames: []string{string(make([]byte, 20000))}}}, nil, "site", 10)
	if !errors.Is(err, ErrLimit) || len(result.Assets) != 1 || result.Assets[0].ID == "" || !result.Partial {
		t.Fatalf("valid source discarded: %+v %v", result, err)
	}
}

func TestAllCompatibleMACAliasesSurviveRestart(t *testing.T) {
	for _, asserted := range []bool{false, true} {
		t.Run(map[bool]string{false: "hardware only", true: "caller assigned"}[asserted], func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "registry.json")
			registry, _ := discovery.OpenRegistry(path, 10)
			identifiers := []asset.Identifier{id("mac", "00:11:22:33:44:01", true), id("mac", "00:11:22:33:44:02", true)}
			if asserted {
				identifiers = append(identifiers, id("asset_id", "assigned", true))
			}
			first, err := MergeObservations([]asset.Asset{{Identifiers: identifiers}}, registry, "site", 10)
			if err != nil {
				t.Fatal(err)
			}
			registry, _ = discovery.OpenRegistry(path, 10)
			for _, mac := range []string{"00:11:22:33:44:01", "00:11:22:33:44:02"} {
				later, err := MergeObservations([]asset.Asset{{Identifiers: []asset.Identifier{id("mac", mac, false)}}}, registry, "site", 10)
				if err != nil || len(later.Assets) != 1 || later.Assets[0].ID != first.Assets[0].ID {
					t.Fatalf("interface lost its durable identity: %+v %v", later, err)
				}
			}
		})
	}
}

func TestWeakLateFactCannotOverrideAuthenticatedFact(t *testing.T) {
	rows := []asset.Asset{
		{Identifiers: []asset.Identifier{id("asset_id", "assigned", true)}, Class: asset.Server, ClassEvidence: asset.Evidence{Source: "system", Authenticated: true}, OS: "Windows Server", OSEvidence: asset.Evidence{Source: "system", Authenticated: true}},
		{Identifiers: []asset.Identifier{id("asset_id", "assigned", true)}, Class: asset.Workstation, ClassEvidence: asset.Evidence{Source: "anonymous"}, OS: "Linux", OSEvidence: asset.Evidence{Source: "anonymous"}},
	}
	result, err := MergeObservations(rows, nil, "site", 10)
	if err != nil || len(result.Assets) != 1 || result.Assets[0].Class != asset.Server || result.Assets[0].OS != "Windows Server" || len(result.Diagnostics) == 0 {
		t.Fatalf("fact precedence/conflict lost: %+v %v", result, err)
	}
}

func TestMergedResultsCanBeMergedAgain(t *testing.T) {
	registry, _ := discovery.OpenRegistry(filepath.Join(t.TempDir(), "registry.json"), 10)
	first, err := MergeObservations([]asset.Asset{{Identifiers: []asset.Identifier{id("asset_id", "assigned", true)}}}, registry, "site", 10)
	if err != nil {
		t.Fatal(err)
	}
	second, err := MergeObservations(first.Assets, registry, "site", 10)
	if err != nil || len(second.Assets) != 1 || second.Assets[0].ID != first.Assets[0].ID {
		t.Fatalf("merged result cannot be enriched again: %+v %v", second, err)
	}
}

func TestUnresolvedObservationRetainsItsProvisionalID(t *testing.T) {
	rows := []asset.Asset{{ID: "00112233-4455-4677-8899-aabbccddeeff", IdentityStatus: "provisional", Hostnames: []string{"unresolved"}}}
	result, err := MergeObservations(rows, nil, "site", 10)
	if err != nil || len(result.Assets) != 1 || result.Assets[0].ID != rows[0].ID || result.Assets[0].IdentityStatus != "provisional" {
		t.Fatalf("provisional observation reference changed: %+v %v", result, err)
	}
}

func TestSharedMACCannotCollapseSeparatelyEstablishedOwners(t *testing.T) {
	registry, _ := discovery.OpenRegistry(filepath.Join(t.TempDir(), "registry.json"), 10)
	a := asset.Asset{Identifiers: []asset.Identifier{id("asset_id", "device-a", true)}}
	b := asset.Asset{Identifiers: []asset.Identifier{id("machine_uuid", "00112233-4455-6677-8899-aabbccddeeff", true)}}
	first, err := MergeObservations([]asset.Asset{a, b}, registry, "site", 10)
	if err != nil || len(first.Assets) != 2 {
		t.Fatalf("initial owners: %+v %v", first, err)
	}
	a.Identifiers = append(a.Identifiers, id("mac", "00:11:22:33:44:55", true))
	b.Identifiers = append(b.Identifiers, id("mac", "00:11:22:33:44:55", true))
	result, err := MergeObservations([]asset.Asset{a, b}, registry, "site", 10)
	if err == nil || !result.Partial || len(result.Assets) != 2 || result.Assets[0].ID != first.Assets[0].ID || result.Assets[1].ID != first.Assets[1].ID {
		t.Fatalf("established owners collapsed: %+v %v", result, err)
	}
}

func TestConflictingDurableClaimsKeepUniqueProvisionalReferences(t *testing.T) {
	rows := []asset.Asset{
		{ID: "assigned", IdentityStatus: "durable", Identifiers: []asset.Identifier{id("machine_uuid", "00112233-4455-6677-8899-aabbccddeeff", true)}},
		{ID: "assigned", IdentityStatus: "durable", Identifiers: []asset.Identifier{id("machine_uuid", "11112233-4455-6677-8899-aabbccddeeff", true)}},
	}
	result, err := MergeObservations(rows, nil, "site", 10)
	if !errors.Is(err, ErrAmbiguous) || len(result.Assets) != 2 || result.Assets[0].ID == result.Assets[1].ID {
		t.Fatalf("conflicting references are not unique: %+v %v", result, err)
	}
	for _, row := range result.Assets {
		if row.IdentityStatus != "provisional" {
			t.Fatalf("conflicting caller ID treated as durable: %+v", row)
		}
	}
}

func TestAmbiguousRegistryAliasRestoresSeparateObservations(t *testing.T) {
	registry, _ := discovery.OpenRegistry(filepath.Join(t.TempDir(), "registry.json"), 10)
	_, err := registry.ResolveBatch("site", []discovery.Device{{IP: "192.0.2.1", MAC: "00:11:22:33:44:55"}, {IP: "192.0.2.2", MAC: "00:11:22:33:44:55"}})
	if !errors.Is(err, discovery.ErrAmbiguous) {
		t.Fatal("fixture did not block shared alias")
	}
	rows := []asset.Asset{
		{Hostnames: []string{"one"}, Identifiers: []asset.Identifier{id("mac", "00:11:22:33:44:55", false)}},
		{Hostnames: []string{"two"}, Identifiers: []asset.Identifier{id("mac", "00:11:22:33:44:55", false)}},
	}
	result, err := MergeObservations(rows, registry, "site", 10)
	if err == nil || len(result.Assets) != 2 || !result.Partial {
		t.Fatalf("ambiguous observations collapsed: %+v %v", result, err)
	}
	for _, row := range result.Assets {
		if row.IdentityStatus != "provisional" || len(row.Hostnames) != 1 {
			t.Fatalf("mixed ambiguous sources: %+v", row)
		}
	}
}
