package discovery

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"sync"
	"unicode"

	"github.com/google/uuid"
)

var ErrAmbiguous = errors.New("ambiguous observed device identity")

const registryMaxBytes = 8 << 20

type Identifier struct {
	Kind   string `json:"kind"`
	Value  string `json:"value"`
	Source string `json:"source"`
}
type Identity struct {
	ID          string       `json:"id,omitempty"`
	ProvidedID  string       `json:"provided_id,omitempty"`
	Status      string       `json:"status"`
	Proof       bool         `json:"proof"`
	Ambiguous   bool         `json:"ambiguous,omitempty"`
	Identifiers []Identifier `json:"identifiers,omitempty"`
	Aliases     []string     `json:"aliases,omitempty"`
}
type registryEntry struct {
	Keys    []string `json:"keys"`
	Aliases []string `json:"aliases,omitempty"`
}
type registryScope struct {
	Entries map[string]*registryEntry `json:"entries"`
	Aliases map[string][]string       `json:"aliases"`
	Blocked map[string]bool           `json:"blocked,omitempty"`
}
type registryState struct {
	Version int                       `json:"version"`
	Scopes  map[string]*registryScope `json:"scopes"`
}
type Registry struct {
	path       string
	maxEntries int
}

var registryMutexes sync.Map

// OpenRegistry opens no network connections and never creates a device from IP alone.
// Keep one durable registry per deployment; Namespace separates sites inside it.
func OpenRegistry(path string, maxEntries int) (*Registry, error) {
	if path == "" || maxEntries < 1 || maxEntries > 100000 {
		return nil, errors.New("registry path and bounded entry capacity required")
	}
	path, err := filepath.Abs(path)
	if err != nil {
		return nil, err
	}
	return &Registry{path: path, maxEntries: maxEntries}, nil
}

func validScope(scope string) bool {
	return len(scope) > 0 && len(scope) <= 128 && !strings.ContainsAny(scope, "\x00\r\n")
}

func (r *Registry) Resolve(scope string, device Device) (Identity, error) {
	identities, err := r.ResolveBatch(scope, []Device{device})
	if len(identities) == 0 {
		return Identity{}, err
	}
	return identities[0], err
}

// LookupOwners reads existing valid aliases without allocating or merging identities.
// Strong identifiers take precedence over MAC-only ownership; multiple owners are explicit.
func (r *Registry) LookupOwners(scope string, devices []Device) ([][]string, error) {
	if !validScope(scope) || len(devices) > 65536 {
		return nil, errors.New("invalid identity lookup scope or count")
	}
	out := make([][]string, len(devices))
	mutex, _ := registryMutexes.LoadOrStore(r.path, &sync.Mutex{})
	guard := mutex.(*sync.Mutex)
	guard.Lock()
	defer guard.Unlock()
	if _, err := os.Lstat(r.path); os.IsNotExist(err) {
		return out, nil
	} else if err != nil {
		return nil, err
	}
	unlock, err := lockRegistry(r.path + ".lock")
	if err != nil {
		return nil, err
	}
	defer unlock()
	state, err := r.load()
	if err != nil {
		return nil, err
	}
	site := state.Scopes[scope]
	if site == nil {
		return out, nil
	}
	for i, device := range devices {
		strong, hardware := map[string]bool{}, map[string]bool{}
		for _, key := range identityKeys(device) {
			if site.Blocked[key] {
				continue
			}
			for _, owner := range site.Aliases[key] {
				if strings.HasPrefix(key, "mac:") {
					hardware[owner] = true
				} else {
					strong[owner] = true
				}
			}
		}
		owners := strong
		if len(owners) == 0 {
			owners = hardware
		}
		for owner := range owners {
			out[i] = append(out[i], owner)
		}
		sort.Strings(out[i])
	}
	return out, nil
}

// ResolveBatch notices duplicate MAC observations before assigning any identities.
// Aliases never merge entries; conflicting aliases stay blocked persistently.
func (r *Registry) ResolveBatch(scope string, devices []Device) ([]Identity, error) {
	if !validScope(scope) || len(devices) > 65536 {
		return nil, errors.New("invalid identity namespace or observation count")
	}
	mutex, _ := registryMutexes.LoadOrStore(r.path, &sync.Mutex{})
	guard := mutex.(*sync.Mutex)
	guard.Lock()
	defer guard.Unlock()
	if err := os.MkdirAll(filepath.Dir(r.path), 0700); err != nil {
		return nil, err
	}
	unlock, err := lockRegistry(r.path + ".lock")
	if err != nil {
		return nil, err
	}
	defer unlock()
	state, err := r.load()
	if err != nil {
		return nil, err
	}
	site := state.Scopes[scope]
	if site == nil {
		if len(state.Scopes) >= 128 {
			return nil, fmt.Errorf("%w: registry namespaces", ErrLimit)
		}
		site = &registryScope{Entries: map[string]*registryEntry{}, Aliases: map[string][]string{}, Blocked: map[string]bool{}}
		state.Scopes[scope] = site
	}
	addresses := map[string]string{}
	for _, device := range devices {
		if device.IP == "" {
			continue
		}
		for _, key := range identityKeys(device) {
			if assertedKey(key) {
				continue
			}
			if prior, ok := addresses[key]; ok && prior != device.IP {
				site.Blocked[key] = true
			}
			addresses[key] = device.IP
		}
	}
	identities := make([]Identity, 0, len(devices))
	reserved := map[string]bool{}
	for _, saved := range state.Scopes {
		for id := range saved.Entries {
			reserved[id] = true
		}
	}
	var resolveErr error
	ambiguousCount := 0
	for _, device := range devices {
		identity, e := resolveDevice(site, device, reserved)
		if e != nil {
			if !errors.Is(e, ErrAmbiguous) {
				return nil, e
			}
			ambiguousCount++
		}
		identities = append(identities, identity)
	}
	if ambiguousCount > 0 {
		resolveErr = fmt.Errorf("%w: %d observations", ErrAmbiguous, ambiguousCount)
	}
	count, aliases := 0, 0
	for _, site := range state.Scopes {
		count += len(site.Entries)
		aliases += len(site.Aliases) + len(site.Blocked)
	}
	if count > r.maxEntries || aliases > r.maxEntries*8 {
		return nil, fmt.Errorf("%w: registry capacity", ErrLimit)
	}
	if err = r.save(state); err != nil {
		return nil, err
	}
	return identities, resolveErr
}

func resolveDevice(site *registryScope, device Device, reserved map[string]bool) (Identity, error) {
	identity := Identity{ProvidedID: device.DeviceID, Status: "unresolved"}
	keys := identityKeys(device)
	for _, key := range keys {
		parts := strings.SplitN(key, ":", 2)
		source := "observed"
		if assertedKey(key) {
			source = "caller_asserted"
		}
		identity.Identifiers = append(identity.Identifiers, Identifier{parts[0], parts[1], source})
	}
	if len(keys) == 0 {
		return identity, nil
	}
	var chosen string
	var ambiguous bool
	strongOwner := ""
	for _, key := range keys {
		if strings.HasPrefix(key, "mac:") {
			continue
		}
		owners := site.Aliases[key]
		if !site.Blocked[key] && len(owners) == 1 {
			if strongOwner != "" && strongOwner != owners[0] {
				for _, k := range keys {
					site.Blocked[k] = true
				}
				identity.Status = "ambiguous"
				identity.Ambiguous = true
				return identity, ErrAmbiguous
			}
			strongOwner = owners[0]
		}
	}
	// Stronger existing aliases win; an IP/DNS/name never participates in matching.
	for _, key := range keys {
		owners := site.Aliases[key]
		if site.Blocked[key] || len(owners) > 1 {
			site.Blocked[key] = true
			ambiguous = true
			continue
		}
		if len(owners) == 1 {
			if chosen == "" {
				chosen = owners[0]
			} else if chosen != owners[0] {
				ambiguous = true
				site.Blocked[key] = true
			}
		}
	}
	if chosen != "" && contradicts(site.Entries[chosen], keys) {
		chosen = ""
		ambiguous = true
	}
	usable := false
	for _, key := range keys {
		if !site.Blocked[key] {
			usable = true
		}
	}
	if !usable {
		identity.Status = "ambiguous"
		identity.Ambiguous = true
		return identity, ErrAmbiguous
	}
	if chosen == "" {
		freshAlias := false
		for _, key := range keys {
			if !site.Blocked[key] && len(site.Aliases[key]) == 0 {
				freshAlias = true
			}
		}
		if !freshAlias {
			identity.Status = "ambiguous"
			identity.Ambiguous = true
			return identity, ErrAmbiguous
		}
		id, err := randomID()
		if err != nil {
			return identity, err
		}
		for reserved[id] {
			id, err = randomID()
			if err != nil {
				return identity, err
			}
		}
		chosen = id
		reserved[id] = true
		site.Entries[id] = &registryEntry{}
	}
	entry := site.Entries[chosen]
	newKeys := 0
	for _, key := range keys {
		if !containsKey(entry.Keys, key) && !site.Blocked[key] {
			newKeys++
		}
	}
	if len(entry.Keys)+newKeys > 64 {
		return identity, fmt.Errorf("%w: identifiers per device", ErrLimit)
	}
	for _, key := range keys {
		owners := site.Aliases[key]
		if site.Blocked[key] {
			ambiguous = true
			continue
		}
		if len(owners) > 0 && owners[0] != chosen {
			site.Blocked[key] = true
			site.Aliases[key] = appendUnique(owners, chosen)
			ambiguous = true
			continue
		}
		site.Aliases[key] = []string{chosen}
		entry.Keys = appendUnique(entry.Keys, key)
	}
	for _, alias := range []string{"ip:" + device.IP, "hostname:" + strings.ToLower(device.Hostname), "dns:" + strings.ToLower(device.DNSName)} {
		if strings.HasSuffix(alias, ":") {
			continue
		}
		if len(alias) > 512 {
			continue
		}
		entry.Aliases = appendUnique(entry.Aliases, alias)
		if len(entry.Aliases) > 64 {
			entry.Aliases = entry.Aliases[len(entry.Aliases)-64:]
		}
	}
	identity.ID = chosen
	identity.Status = "observed_hardware"
	for _, identifier := range identity.Identifiers {
		if identifier.Source == "caller_asserted" {
			identity.Status = "caller_asserted"
			break
		}
	}
	identity.Aliases = append([]string(nil), entry.Aliases...)
	if ambiguous {
		identity.Ambiguous = true
		return identity, ErrAmbiguous
	}
	return identity, nil
}

// CanonicalIdentifiers returns only validated identity evidence, never IP/name aliases.
func CanonicalIdentifiers(device Device) []Identifier {
	out := []Identifier{}
	for _, key := range identityKeys(device) {
		parts := strings.SplitN(key, ":", 2)
		source := "observed"
		if assertedKey(key) {
			source = "caller_asserted"
		}
		out = append(out, Identifier{Kind: parts[0], Value: parts[1], Source: source})
	}
	return out
}

func assertedKey(key string) bool {
	for _, prefix := range []string{"external:", "asset_id:", "machine_uuid:", "ad_guid:"} {
		if strings.HasPrefix(key, prefix) {
			return true
		}
	}
	return false
}

func contradicts(entry *registryEntry, keys []string) bool {
	if entry == nil {
		return false
	}
	for _, key := range keys {
		kind := strings.SplitN(key, ":", 2)[0]
		if kind == "mac" {
			continue
		}
		for _, old := range entry.Keys {
			if strings.HasPrefix(old, kind+":") && old != key {
				return true
			}
		}
	}
	return false
}

func identityKeys(device Device) []string {
	var keys []string
	if value := strings.TrimSpace(device.TrustedID); value != "" && len(value) <= 256 && !strings.ContainsAny(value, "\x00\r\n") {
		keys = append(keys, "external:"+value)
	}
	for _, kind := range []string{"asset_id", "machine_uuid", "ad_guid"} {
		value := strings.TrimSpace(device.TrustedIDs[kind])
		if value == "" || len(value) > 256 || strings.ContainsAny(value, "\x00\r\n") {
			continue
		}
		if kind != "asset_id" {
			parsed, err := uuid.Parse(value)
			if err != nil || parsed == uuid.Nil {
				continue
			}
			value = parsed.String()
		}
		keys = append(keys, kind+":"+value)
	}
	manufacturer := strings.ToLower(strings.Join(strings.Fields(device.Manufacturer), " "))
	serial := strings.ToUpper(strings.Join(strings.Fields(device.SerialNumber), " "))
	if len(manufacturer) > 0 && len(manufacturer) <= 128 && validSerial(serial) {
		encoded, _ := json.Marshal([]string{manufacturer, serial})
		keys = append(keys, "serial:"+string(encoded))
	}
	if mac := canonicalMAC(device.MAC); mac != "" {
		keys = append(keys, "mac:"+mac)
	}
	return keys
}

func canonicalMAC(raw string) string {
	mac, err := net.ParseMAC(strings.TrimSpace(raw))
	if err != nil || len(mac) != 6 || mac[0]&3 != 0 {
		return ""
	}
	allZero := true
	for _, b := range mac {
		allZero = allZero && b == 0
	}
	if allZero {
		return ""
	}
	return strings.ToLower(mac.String())
}
func validSerial(serial string) bool {
	if len(serial) < 4 || len(serial) > 128 {
		return false
	}
	var normalized strings.Builder
	for _, r := range serial {
		if unicode.IsLetter(r) || unicode.IsDigit(r) {
			normalized.WriteRune(unicode.ToLower(r))
		}
	}
	simple := normalized.String()
	if strings.Trim(simple, "0") == "" {
		return false
	}
	switch simple {
	case "", "unknown", "none", "default", "defaultstring", "tobefilledbyoem", "systemserialnumber", "notapplicable", "notspecified", "notavailable", "notset", "unknownserial", "chassisserialnumber", "123456789":
		return false
	}
	return !strings.ContainsAny(serial, "\x00\r\n")
}
func appendUnique(values []string, value string) []string {
	for _, old := range values {
		if old == value {
			return values
		}
	}
	return append(values, value)
}

func containsKey(values []string, value string) bool {
	for _, old := range values {
		if old == value {
			return true
		}
	}
	return false
}
func randomID() (string, error) {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	b[6] = (b[6] & 15) | 64
	b[8] = (b[8] & 63) | 128
	return hex.EncodeToString(b[:4]) + "-" + hex.EncodeToString(b[4:6]) + "-" + hex.EncodeToString(b[6:8]) + "-" + hex.EncodeToString(b[8:10]) + "-" + hex.EncodeToString(b[10:]), nil
}

func validUUID(value string) bool {
	if len(value) != 36 || value[8] != '-' || value[13] != '-' || value[18] != '-' || value[23] != '-' {
		return false
	}
	bytes, err := hex.DecodeString(strings.ReplaceAll(value, "-", ""))
	return err == nil && len(bytes) == 16 && bytes[6]>>4 == 4 && bytes[8]>>6 == 2
}

func (r *Registry) load() (*registryState, error) {
	state := &registryState{Version: 1, Scopes: map[string]*registryScope{}}
	info, err := os.Lstat(r.path)
	if os.IsNotExist(err) {
		return state, nil
	}
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() || info.Size() > registryMaxBytes {
		return nil, errors.New("invalid or oversized registry file")
	}
	if err = privateRegistryFile(r.path); err != nil {
		return nil, err
	}
	f, err := os.Open(r.path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, registryMaxBytes+1))
	if err != nil {
		return nil, err
	}
	if len(data) > registryMaxBytes {
		return nil, fmt.Errorf("%w: registry bytes", ErrLimit)
	}
	if err = json.Unmarshal(data, state); err != nil {
		return nil, fmt.Errorf("decode registry: %w", err)
	}
	if state.Version != 1 || state.Scopes == nil {
		return nil, errors.New("unsupported registry schema")
	}
	total := 0
	idsSeen := map[string]bool{}
	for _, site := range state.Scopes {
		if site == nil || site.Entries == nil || site.Aliases == nil {
			return nil, errors.New("invalid registry scope")
		}
		if site.Blocked == nil {
			site.Blocked = map[string]bool{}
		}
		total += len(site.Entries)
		for id, entry := range site.Entries {
			if entry == nil || !validUUID(id) || idsSeen[id] || len(entry.Keys) > 64 || len(entry.Aliases) > 64 {
				return nil, errors.New("invalid registry entry")
			}
			idsSeen[id] = true
		}
		for _, ids := range site.Aliases {
			for _, id := range ids {
				if site.Entries[id] == nil {
					return nil, errors.New("registry alias references missing device")
				}
			}
		}
		for key, owners := range site.Aliases {
			if !site.Blocked[key] {
				if len(owners) != 1 || !containsKey(site.Entries[owners[0]].Keys, key) {
					return nil, errors.New("inconsistent registry alias")
				}
			}
		}
		for id, entry := range site.Entries {
			for _, key := range entry.Keys {
				if !containsKey(site.Aliases[key], id) {
					return nil, errors.New("inconsistent registry identifier")
				}
			}
		}
	}
	if total > r.maxEntries {
		return nil, fmt.Errorf("%w: registry entries", ErrLimit)
	}
	return state, nil
}

func (r *Registry) save(state *registryState) error {
	// Stable ordering makes the registry inspectable without affecting identity.
	for _, site := range state.Scopes {
		for _, entry := range site.Entries {
			sort.Strings(entry.Keys)
		}
	}
	data, err := json.Marshal(state)
	if err != nil {
		return err
	}
	if len(data) > registryMaxBytes {
		return fmt.Errorf("%w: registry bytes", ErrLimit)
	}
	f, err := os.CreateTemp(filepath.Dir(r.path), ".identity-*.tmp")
	if err != nil {
		return err
	}
	path := f.Name()
	defer os.Remove(path)
	if err = f.Chmod(0600); err == nil {
		err = privateRegistryFile(path)
	}
	if err == nil {
		_, err = f.Write(data)
	}
	if err == nil {
		err = f.Sync()
	}
	closeErr := f.Close()
	if err == nil {
		err = closeErr
	}
	if err != nil {
		return err
	}
	if err = os.Rename(path, r.path); err != nil {
		return err
	}
	if runtime.GOOS != "windows" {
		directory, e := os.Open(filepath.Dir(r.path))
		if e != nil {
			return e
		}
		defer directory.Close()
		return directory.Sync()
	}
	return nil
}
