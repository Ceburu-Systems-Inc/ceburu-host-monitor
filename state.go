package hostmonitor

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"math"
	"os"
	"path/filepath"
	"slices"
	"sort"
)

type taskState struct {
	Initialized bool              `json:"initialized"`
	Entries     map[string]string `json:"entries"`
	Cursor      json.RawMessage   `json:"cursor,omitempty"`
}

// SaveCredentialNames and RestoreCredentialNames are filled in by the transport package when it loads,
// so the state file can remember which credential name worked for each target without this package
// importing the transport.
var (
	SaveCredentialNames    = func() map[string]string { return nil }
	RestoreCredentialNames = func(map[string]string) {}
)

// SaveVSphereOwnership and RestoreVSphereOwnership are filled in by the hypervisor package the same
// way: which vCenter target owns which ESXi hosts. Restore gets the runner's vSphere target IDs,
// so ownership by a vCenter no longer monitored is dropped.
var (
	SaveVSphereOwnership    = func() json.RawMessage { return nil }
	RestoreVSphereOwnership = func(json.RawMessage, []string) {}
)

// vsphereStateKey is the States entry whose cursor holds the vSphere ownership. Task keys are hex
// digests, so it never names a task, and a build that predates it skips it as a task no longer run.
const vsphereStateKey = "vsphere"

type stateFile struct {
	Version int                  `json:"version"`
	States  map[string]taskState `json:"states"`
	// Credentials holds, per target, the name of the credential that last worked (never a secret).
	Credentials map[string]string `json:"credentials,omitempty"`
	// VSphere is the vSphere ownership as earlier builds of this branch saved it; it is read, never
	// written (see vsphereStateKey).
	VSphere json.RawMessage `json:"vsphere,omitempty"`
}

func stateSize(s taskState) (int, int64) {
	n := len(s.Entries)
	size := int64(len(s.Cursor) + 128)
	for id, d := range s.Entries {
		size += int64(len(id) + len(d) + 96)
	}
	return n, size
}

func prepareState(previous taskState, res Result, changesOnly bool, limit int) (taskState, []Record, []Change, error) {
	if len(res.Records) > limit {
		return taskState{}, nil, nil, errors.New("record_limit")
	}
	if len(res.Cursor) > 65536 || len(res.Cursor) > 0 && !json.Valid(res.Cursor) {
		return taskState{}, nil, nil, errors.New("invalid_cursor")
	}
	next := taskState{Initialized: true, Entries: make(map[string]string), Cursor: append(json.RawMessage(nil), res.Cursor...)}
	if len(next.Cursor) == 0 {
		next.Cursor = append(json.RawMessage(nil), previous.Cursor...)
	}
	if res.Partial && !res.Events {
		for k, v := range previous.Entries {
			next.Entries[k] = v
		}
	}
	// Event cursors are authoritative; retain just the current page's IDs so a
	// repeated page can be suppressed without an ever-growing event-ID cache.
	if res.Events && len(res.Records) == 0 {
		for k, v := range previous.Entries {
			next.Entries[k] = v
		}
	}
	records := []Record{}
	changes := []Change{}
	seen := map[string]bool{}
	for _, record := range res.Records {
		if record.ID == "" || len(record.ID) > 1024 || seen[record.ID] {
			return taskState{}, nil, nil, errors.New("invalid_or_duplicate_record_id")
		}
		seen[record.ID] = true
		for _, m := range record.Metrics {
			if math.IsInf(m.Value, 0) || math.IsNaN(m.Value) || (m.Type != "gauge" && m.Type != "counter") || m.Unit == "" {
				return taskState{}, nil, nil, errors.New("invalid_metric")
			}
		}
		data, e := json.Marshal(record.Attributes)
		if e != nil {
			return taskState{}, nil, nil, errors.New("invalid_attributes")
		}
		sum := sha256.Sum256(data)
		digest := hex.EncodeToString(sum[:])
		next.Entries[record.ID] = digest
		old, exists := previous.Entries[record.ID]
		changed := !exists || old != digest
		if !res.Events && previous.Initialized && changed {
			operation := "added"
			if exists {
				operation = "changed"
			}
			r := record
			changes = append(changes, Change{Operation: operation, ID: record.ID, Record: &r})
		}
		if (!res.Events && (!changesOnly || changed || !previous.Initialized || len(record.Metrics) > 0)) || (res.Events && !exists) {
			records = append(records, record)
		}
	}
	if previous.Initialized && !res.Partial && !res.Events {
		ids := []string{}
		for id := range previous.Entries {
			if !seen[id] {
				ids = append(ids, id)
			}
		}
		sort.Strings(ids)
		for _, id := range ids {
			changes = append(changes, Change{Operation: "removed", ID: id})
		}
	}
	return next, records, changes, nil
}

func (r *Runner) loadState() (err error) {
	var saved stateFile
	defer func() {
		if err == nil {
			ownership := saved.VSphere
			if s, ok := saved.States[vsphereStateKey]; ok {
				ownership = s.Cursor
			}
			RestoreVSphereOwnership(ownership, r.vsphereTargets())
		}
	}()
	if r.config.StatePath == "" {
		return nil
	}
	f, e := os.Open(r.config.StatePath)
	if errors.Is(e, os.ErrNotExist) {
		return nil
	}
	if e != nil {
		return e
	}
	defer f.Close()
	info, e := f.Stat()
	if e != nil {
		return e
	}
	if !info.Mode().IsRegular() || info.Size() > r.config.Limits.MaxStateBytes {
		return errors.New("state file is not regular or exceeds byte limit")
	}
	d := json.NewDecoder(io.LimitReader(f, r.config.Limits.MaxStateBytes+1))
	d.DisallowUnknownFields()
	if e = d.Decode(&saved); e != nil {
		return fmt.Errorf("invalid state file: %w", e)
	}
	var extra any
	if d.Decode(&extra) != io.EOF || saved.Version != 1 {
		return errors.New("invalid state file version or trailing data")
	}
	for key, s := range saved.States {
		if _, ok := r.byKey[key]; !ok {
			continue
		}
		if len(s.Cursor) > 65536 || len(s.Cursor) > 0 && !json.Valid(s.Cursor) {
			return errors.New("invalid saved cursor")
		}
		for id, digest := range s.Entries {
			b, e := hex.DecodeString(digest)
			if id == "" || len(id) > 1024 || e != nil || len(b) != 32 {
				return errors.New("invalid saved state entry")
			}
		}
		n, b := stateSize(s)
		r.entryCount += n
		r.stateBytes += b
		if r.entryCount > r.config.Limits.MaxStateEntries || r.stateBytes > r.config.Limits.MaxStateBytes {
			return errors.New("saved state exceeds configured capacity")
		}
		r.states[key] = s
	}
	RestoreCredentialNames(saved.Credentials)
	return nil
}

// vsphereTargets are the IDs of the vSphere targets this runner monitors; excluded ones are not.
func (r *Runner) vsphereTargets() []string {
	var ids []string
	for _, t := range r.tasks {
		if t.target.Transport == "vsphere" && !t.ignored && !slices.Contains(ids, t.target.ID) {
			ids = append(ids, t.target.ID)
		}
	}
	return ids
}

// saveState serializes under the state lock; writes use a temp file in the same
// directory so replacing a snapshot never exposes partially written JSON.
func (r *Runner) saveState() error {
	if r.config.StatePath == "" {
		return nil
	}
	r.saveMu.Lock()
	defer r.saveMu.Unlock()
	r.mu.Lock()
	states := r.states
	if ownership := SaveVSphereOwnership(); len(ownership) > 0 {
		states = maps.Clone(r.states)
		states[vsphereStateKey] = taskState{Cursor: ownership}
	}
	data, e := json.Marshal(stateFile{Version: 1, States: states, Credentials: SaveCredentialNames()})
	r.mu.Unlock()
	if e != nil {
		return e
	}
	if int64(len(data)) > r.config.Limits.MaxStateBytes {
		return errors.New("encoded state exceeds max_state_bytes")
	}
	dir := filepath.Dir(r.config.StatePath)
	if e = os.MkdirAll(dir, 0700); e != nil {
		return e
	}
	if info, e := os.Lstat(r.config.StatePath); e == nil && info.Mode()&os.ModeSymlink != 0 {
		return errors.New("state path must not be a symlink")
	}
	f, e := os.CreateTemp(dir, ".host-state-*")
	if e != nil {
		return e
	}
	name := f.Name()
	defer os.Remove(name)
	if e = f.Chmod(0600); e == nil {
		_, e = f.Write(data)
	}
	if e == nil {
		e = f.Sync()
	}
	closeErr := f.Close()
	if e != nil {
		return e
	}
	if closeErr != nil {
		return closeErr
	}
	return os.Rename(name, r.config.StatePath)
}

// reserve books the state growth from previous to next against the state budget, so concurrent
// polls cannot overrun it together. commit(true) stores next; commit(false) only frees the booking.
func (r *Runner) reserve(key string, previous, next taskState) (commit func(bool), err error) {
	prevN, prevB := stateSize(previous)
	if previous.Entries == nil {
		prevB = 0
	}
	nextN, nextB := stateSize(next)
	growN, growB := max(0, nextN-prevN), max(0, nextB-prevB)
	r.mu.Lock()
	defer r.mu.Unlock()
	limits := r.config.Limits
	if r.entryCount+r.reservedEntries+growN > limits.MaxStateEntries || r.stateBytes+r.reservedBytes+growB > limits.MaxStateBytes {
		return nil, failure("state_capacity", errors.New("state budget full"))
	}
	r.reservedEntries += growN
	r.reservedBytes += growB
	return func(store bool) {
		r.mu.Lock()
		defer r.mu.Unlock()
		r.reservedEntries -= growN
		r.reservedBytes -= growB
		if store {
			r.states[key] = next
			r.entryCount += nextN - prevN
			r.stateBytes += nextB - prevB
		}
	}, nil
}
