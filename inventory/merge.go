package inventory

import (
	"encoding/json"
	"errors"
	"sort"
	"strconv"
	"strings"

	"github.com/Ceburu-Systems-Inc/ceburu-host-monitor/asset"
	"github.com/Ceburu-Systems-Inc/ceburu-host-monitor/discovery"
	"github.com/google/uuid"
)

func MergeObservations(observations []asset.Asset, registry *discovery.Registry, namespace string, maxAssets int) (Result, error) {
	out := Result{Assets: []asset.Asset{}}
	if maxAssets < 1 || maxAssets > 10000 || len(observations) > 65536 || len(namespace) == 0 || len(namespace) > 128 || strings.ContainsAny(namespace, "\x00\r\n") {
		out.Partial = true
		return out, ErrLimit
	}
	parents := make([]int, len(observations))
	claims := make([]map[string]string, len(observations))
	owners := map[string][]int{}
	rows := make([]asset.Asset, len(observations))
	valid := make([]bool, len(observations))
	var mergeErr error
	for i, row := range observations {
		parents[i], claims[i] = i, map[string]string{}
		data, err := json.Marshal(row)
		if err != nil || len(data) > 16384 || len(row.Identifiers) > 64 {
			mergeErr = errors.Join(mergeErr, ErrLimit)
			out.Diagnostics = append(out.Diagnostics, Diagnostic{"merge", "observation_limit", "Oversized observation rejected; other sources are retained."})
			continue
		}
		_ = json.Unmarshal(data, &rows[i])
		valid[i] = true
		hasAssetID := false
		for _, identifier := range row.Identifiers {
			if key, kind := identityKey(identifier); key != "" && kind == "asset_id" {
				hasAssetID = true
			}
		}
		if row.IdentityStatus == "durable" && row.ID != "" && !hasAssetID {
			rows[i].Identifiers = append(rows[i].Identifiers, asset.Identifier{Kind: "asset_id", Value: row.ID, Evidence: asset.Evidence{Source: "caller", Authenticated: true}})
		}
		rowKeys := []string{}
		for _, identifier := range rows[i].Identifiers {
			key, kind := identityKey(identifier)
			if key == "" {
				continue
			}
			rowKeys = append(rowKeys, key)
			if kind != "mac" {
				if previous := claims[i][kind]; previous != "" && previous != key {
					valid[i] = false
					mergeErr = errors.Join(mergeErr, ErrAmbiguous)
					out.Diagnostics = append(out.Diagnostics, Diagnostic{"merge", "identifier_conflict", "One observation contains incompatible stable identifiers."})
					break
				}
				claims[i][kind] = key
			}
		}
		if valid[i] {
			for _, key := range rowKeys {
				owners[key] = append(owners[key], i)
			}
		}
	}
	registryReady := registry != nil
	if registry != nil {
		devices := make([]discovery.Device, len(rows))
		for i, row := range rows {
			if valid[i] {
				devices[i] = registryDevice(row)
			}
		}
		established, err := registry.LookupOwners(namespace, devices)
		if err != nil {
			registryReady = false
			mergeErr = errors.Join(mergeErr, err)
			out.Diagnostics = append(out.Diagnostics, Diagnostic{"merge", "registry_unavailable", "Existing identity ownership could not be read; observations were not combined."})
			for i := range claims {
				claims[i]["registry_unavailable"] = strconv.Itoa(i)
			}
		} else {
			for i, ids := range established {
				if !valid[i] {
					continue
				}
				if len(ids) > 1 {
					valid[i] = false
					mergeErr = errors.Join(mergeErr, ErrAmbiguous)
					out.Diagnostics = append(out.Diagnostics, Diagnostic{"merge", "identifier_conflict", "One observation refers to separately established durable identities."})
					continue
				}
				if len(ids) == 1 {
					claims[i]["registry_owner"] = ids[0]
					owners["registry_owner:"+ids[0]] = append(owners["registry_owner:"+ids[0]], i)
					rows[i].ID, rows[i].IdentityStatus = ids[0], "durable"
				}
			}
		}
	}
	var root func(int) int
	root = func(i int) int {
		if parents[i] != i {
			parents[i] = root(parents[i])
		}
		return parents[i]
	}
	keys := make([]string, 0, len(owners))
	for key := range owners {
		keys = append(keys, key)
	}
	sort.Slice(keys, func(i, j int) bool {
		im, jm := strings.HasPrefix(keys[i], "mac:"), strings.HasPrefix(keys[j], "mac:")
		if im != jm {
			return !im
		}
		return keys[i] < keys[j]
	})
	for _, key := range keys {
		roots := []int{}
		seen := map[int]bool{}
		for _, index := range owners[key] {
			if !valid[index] {
				continue
			}
			r := root(index)
			if !seen[r] {
				roots = append(roots, r)
				seen[r] = true
			}
		}
		conflict := false
		combined := map[string]string{}
		for _, r := range roots {
			for kind, value := range claims[r] {
				if prior := combined[kind]; prior != "" && prior != value {
					conflict = true
				}
				combined[kind] = value
			}
		}
		if conflict {
			out.Diagnostics = append(out.Diagnostics, Diagnostic{"merge", "identifier_conflict", "Shared identifier has incompatible stable identities; observations remain separate."})
			mergeErr = errors.Join(mergeErr, ErrAmbiguous)
			continue
		}
		if len(roots) > 1 {
			sort.Ints(roots)
			for _, r := range roots[1:] {
				parents[r] = roots[0]
			}
			claims[roots[0]] = combined
		}
	}
	positions := map[int]int{}
	members := [][]asset.Asset{}
	for i, row := range rows {
		if !valid[i] {
			continue
		}
		r := root(i)
		position, exists := positions[r]
		if !exists {
			if len(out.Assets) >= maxAssets {
				mergeErr = errors.Join(mergeErr, ErrLimit)
				positions[r] = -1
				continue
			}
			position = len(out.Assets)
			positions[r] = position
			out.Assets = append(out.Assets, asset.Asset{Class: asset.Unknown})
			members = append(members, []asset.Asset{})
		}
		if position < 0 {
			continue
		}
		members[position] = append(members[position], row)
		previous := out.Assets[position]
		if previous.Class != asset.Unknown && row.Class != "" && row.Class != asset.Unknown && asset.Normalize(string(row.Class)) != previous.Class || previous.OS != "" && row.OS != "" && previous.OS != row.OS {
			out.Diagnostics = append(out.Diagnostics, Diagnostic{"merge", "fact_conflict", "Sources disagree on class or OS; authenticated evidence has priority and weaker late observations do not replace it."})
		}
		mergeAsset(&out.Assets[position], row)
	}
	if registryReady && len(out.Assets) > 0 {
		devices := make([]discovery.Device, len(out.Assets))
		for i, row := range out.Assets {
			devices[i] = registryDevice(row)
		}
		identities, err := registry.ResolveBatch(namespace, devices)
		mergeErr = errors.Join(mergeErr, err)
		extraDevices := []discovery.Device{}
		extraOwners := []int{}
		for i, identity := range identities {
			if identity.ID != "" {
				out.Assets[i].ID = identity.ID
				out.Assets[i].IdentityStatus = "durable"
				device := devices[i]
				macs := []string{}
				for _, identifier := range out.Assets[i].Identifiers {
					if key, kind := identityKey(identifier); kind == "mac" {
						macs = unique(macs, strings.TrimPrefix(key, "mac:"))
					}
				}
				if len(macs) > 1 {
					if len(device.TrustedIDs) == 0 && device.Manufacturer == "" {
						// Link other interfaces to this already assigned observational identity.
						device.TrustedID = "inventory:" + identity.ID
						extraDevices = append(extraDevices, device)
						extraOwners = append(extraOwners, i)
					}
					for _, mac := range macs {
						if mac != devices[i].MAC {
							device.MAC = mac
							extraDevices = append(extraDevices, device)
							extraOwners = append(extraOwners, i)
						}
					}
				}
			} else if errors.Is(err, discovery.ErrAmbiguous) {
				for index, original := range members[i] {
					restored := asset.Asset{Class: asset.Unknown}
					mergeAsset(&restored, original)
					restored.ID = ""
					restored.IdentityStatus = "provisional"
					if index == 0 {
						out.Assets[i] = restored
					} else if len(out.Assets) < maxAssets {
						out.Assets = append(out.Assets, restored)
					} else {
						mergeErr = errors.Join(mergeErr, ErrLimit)
						break
					}
				}
				out.Diagnostics = append(out.Diagnostics, Diagnostic{"merge", "identifier_conflict", "Registry ownership was ambiguous; original source observations remain separate provisional assets."})
			}
		}
		if len(extraDevices) > 0 {
			aliases, err := registry.ResolveBatch(namespace, extraDevices)
			mergeErr = errors.Join(mergeErr, err)
			for i, identity := range aliases {
				if identity.ID != "" && identity.ID != out.Assets[extraOwners[i]].ID {
					mergeErr = errors.Join(mergeErr, ErrAmbiguous)
				}
			}
		}
	}
	durableOwners := map[string][]int{}
	for i, row := range out.Assets {
		if row.IdentityStatus == "durable" && row.ID != "" {
			durableOwners[row.ID] = append(durableOwners[row.ID], i)
		}
	}
	reserved := map[string]bool{}
	for id, indices := range durableOwners {
		if len(indices) == 1 {
			reserved[id] = true
			continue
		}
		mergeErr = errors.Join(mergeErr, ErrAmbiguous)
		out.Diagnostics = append(out.Diagnostics, Diagnostic{"merge", "identifier_conflict", "A repeated durable ID has incompatible stable claims; separate provisional references were assigned."})
		for _, i := range indices {
			out.Assets[i].ID = ""
			out.Assets[i].IdentityStatus = "provisional"
		}
	}
	addressOwners := map[string]int{}
	ids := map[string]bool{}
	for i := range out.Assets {
		row := &out.Assets[i]
		if row.ID == "" || row.IdentityStatus == "provisional" && (ids[row.ID] || reserved[row.ID]) {
			id, err := uuid.NewRandom()
			if err != nil {
				return out, errors.Join(mergeErr, err)
			}
			row.ID = id.String()
			row.IdentityStatus = "provisional"
		}
		ids[row.ID] = true
		for _, address := range append(append([]string{}, row.Addresses...), row.Hostnames...) {
			if owner, exists := addressOwners[address]; exists && owner != i {
				out.Diagnostics = append(out.Diagnostics, Diagnostic{"merge", "correlation_only", "An address or hostname is shared by distinct identities; it was not used to merge assets."})
			} else {
				addressOwners[address] = i
			}
		}
	}
	out.Partial = mergeErr != nil
	return out, mergeErr
}

func identityKey(identifier asset.Identifier) (string, string) {
	device := discovery.Device{}
	switch identifier.Kind {
	case "asset_id", "machine_uuid", "ad_guid":
		if !identifier.Evidence.Authenticated {
			return "", ""
		}
		device.TrustedIDs = map[string]string{identifier.Kind: identifier.Value}
	case "serial":
		device.Manufacturer, device.SerialNumber = identifier.Namespace, identifier.Value
	case "mac":
		device.MAC = identifier.Value
	default:
		return "", ""
	}
	for _, canonical := range discovery.CanonicalIdentifiers(device) {
		return canonical.Kind + ":" + canonical.Value, canonical.Kind
	}
	return "", ""
}

func mergeAsset(destination *asset.Asset, row asset.Asset) {
	if row.IdentityStatus == "durable" && destination.ID == "" {
		destination.ID = row.ID
		destination.IdentityStatus = "durable"
	}
	if row.IdentityStatus == "provisional" && destination.ID == "" {
		if parsed, err := uuid.Parse(row.ID); err == nil && parsed != uuid.Nil {
			destination.ID = parsed.String()
			destination.IdentityStatus = "provisional"
		}
	}
	for _, value := range row.Addresses {
		destination.Addresses = unique(destination.Addresses, value)
	}
	for _, value := range row.Hostnames {
		destination.Hostnames = unique(destination.Hostnames, strings.ToLower(strings.TrimSuffix(value, ".")))
	}
	for _, source := range row.Sources {
		destination.Sources = unique(destination.Sources, source)
	}
	for _, identifier := range row.Identifiers {
		duplicate := false
		for _, existing := range destination.Identifiers {
			if existing == identifier {
				duplicate = true
				break
			}
		}
		if !duplicate {
			destination.Identifiers = append(destination.Identifiers, identifier)
		}
		destination.Sources = unique(destination.Sources, identifier.Evidence.Source)
	}
	if classRank(row.Class, row.ClassEvidence) > classRank(destination.Class, destination.ClassEvidence) {
		destination.Class = asset.Normalize(string(row.Class))
		destination.ClassEvidence = row.ClassEvidence
	}
	if row.OS != "" && (destination.OS == "" || row.OSEvidence.Authenticated && !destination.OSEvidence.Authenticated) {
		destination.OS = row.OS
		destination.OSEvidence = row.OSEvidence
	}
	destination.Sources = unique(destination.Sources, row.ClassEvidence.Source)
	destination.Sources = unique(destination.Sources, row.OSEvidence.Source)
}

func classRank(class asset.Class, evidence asset.Evidence) int {
	class = asset.Normalize(string(class))
	if class == asset.Unknown {
		return 0
	}
	rank := 1
	if class == asset.DomainController {
		rank = 3
	}
	if evidence.Authenticated {
		rank += 10
	}
	return rank
}

func unique(values []string, value string) []string {
	if value == "" {
		return values
	}
	for _, existing := range values {
		if existing == value {
			return values
		}
	}
	return append(values, value)
}

func registryDevice(row asset.Asset) discovery.Device {
	device := discovery.Device{}
	if len(row.Addresses) > 0 {
		device.IP = row.Addresses[0]
	}
	if len(row.Hostnames) > 0 {
		device.Hostname = row.Hostnames[0]
	}
	device.TrustedIDs = map[string]string{}
	for _, identifier := range row.Identifiers {
		key, kind := identityKey(identifier)
		switch kind {
		case "asset_id", "machine_uuid", "ad_guid":
			device.TrustedIDs[kind] = strings.TrimPrefix(key, kind+":")
		case "mac":
			if device.MAC == "" {
				device.MAC = strings.TrimPrefix(key, "mac:")
			}
		case "serial":
			device.Manufacturer = identifier.Namespace
			device.SerialNumber = identifier.Value
		}
	}
	return device
}
