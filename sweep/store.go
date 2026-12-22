package sweep

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"sync"
	"time"
)

// Entry is everything remembered about one address. A device that stops answering stays here, marked
// down; it is never deleted just for being quiet.
type Entry struct {
	IP        string    `json:"ip"`
	FirstSeen time.Time `json:"first_seen"`
	LastSeen  time.Time `json:"last_seen,omitzero"` // last time it answered
	Checked   time.Time `json:"checked,omitzero"`   // last probe, answered or not
	Up        bool      `json:"up"`
	Misses    int       `json:"misses"` // probes in a row with no answer

	Guess     Guess             `json:"guess"`
	OpenPorts []int             `json:"open_ports,omitempty"`
	Banners   map[string]string `json:"banners,omitempty"`
	RTTMillis float64           `json:"rtt_ms,omitempty"`

	// Authenticated means a credential from the pool logged in; Credential is its name, never a secret.
	Authenticated bool      `json:"authenticated"`
	Credential    string    `json:"credential,omitempty"`
	Hostname      string    `json:"hostname,omitempty"`
	IdentifyCode  string    `json:"identify_code,omitempty"` // why the last login attempt failed, or vcenter_managed: left to its vCenter, no login
	IdentifiedAt  time.Time `json:"identified_at,omitzero"`
	MachineID     string    `json:"machine_id,omitempty"` // host_id the login reported
	SNMPVersion   string    `json:"snmp_version,omitempty"`

	// VSphere is the last vSphere identity probe outcome (esxi, vcenter, endpoint, none, unreachable,
	// inconclusive); the check time and failures in a row pace the next probe.
	VSphere         string    `json:"vsphere,omitempty"`
	VSphereChecked  time.Time `json:"vsphere_checked,omitzero"`
	VSphereFailures int       `json:"vsphere_failures,omitempty"`

	// Listed means the import file names this address. The hint fields are the file's words, kept apart
	// from what discovery observed; Comment says where the two disagree.
	Listed        bool   `json:"listed,omitempty"`
	ImportOS      string `json:"import_os,omitempty"`
	ImportMAC     string `json:"import_mac,omitempty"`
	ImportMachine string `json:"import_machine_id,omitempty"`
	Comment       string `json:"comment,omitempty"`

	// VM is set for an address that only a vCenter's VM list brought in (no range or import entry
	// names it): the VM's instance UUID, its guest host name and its other guest addresses.
	VM           string   `json:"vm,omitempty"`
	VMHostname   string   `json:"vm_hostname,omitempty"`
	SecondaryIPs []string `json:"secondary_ips,omitempty"`
}

// Store keeps the entries in memory and in one private JSON file.
type Store struct {
	mu      sync.Mutex
	path    string
	max     int
	entries map[string]*Entry
}

const storeVersion = 1

type storeFile struct {
	Version int      `json:"version"`
	Entries []*Entry `json:"entries"`
}

// OpenStore loads the file when it exists. A corrupt file is an error, not a silent reset, because
// resetting would forget which devices are down.
func OpenStore(path string, max int) (*Store, error) {
	s := &Store{path: path, max: max, entries: map[string]*Entry{}}
	data, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return s, nil
	}
	if err != nil {
		return nil, err
	}
	var file storeFile
	if err = json.Unmarshal(data, &file); err != nil || file.Version != storeVersion {
		return nil, fmt.Errorf("discovery state %s is unreadable or from another version", path)
	}
	for _, e := range file.Entries {
		if e != nil && e.IP != "" && len(s.entries) < max {
			s.entries[e.IP] = e
		}
	}
	return s, nil
}

// Get returns a copy.
func (s *Store) Get(ip string) (Entry, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	e, ok := s.entries[ip]
	if !ok {
		return Entry{}, false
	}
	return *e, true
}

// Update applies fn to the entry for ip, creating it when absent, and returns the result. It reports
// false when the store is full and ip is new.
func (s *Store) Update(ip string, fn func(*Entry, bool)) (Entry, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	e, ok := s.entries[ip]
	if !ok {
		if len(s.entries) >= s.max {
			return Entry{}, false
		}
		e = &Entry{IP: ip}
		s.entries[ip] = e
	}
	fn(e, !ok)
	return *e, true
}

// Delete removes an entry.
func (s *Store) Delete(ip string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.entries, ip)
}

// All returns copies sorted by address.
func (s *Store) All() []Entry {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]Entry, 0, len(s.entries))
	for _, e := range s.entries {
		out = append(out, *e)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].IP < out[j].IP })
	return out
}

// Save writes the file through a temporary one, so a crash never leaves half a file.
func (s *Store) Save() error {
	entries := s.All()
	file := storeFile{Version: storeVersion}
	for i := range entries {
		file.Entries = append(file.Entries, &entries[i])
	}
	data, err := json.Marshal(file)
	if err != nil {
		return err
	}
	return writeFileAtomic(s.path, data)
}

func writeFileAtomic(path string, data []byte) error {
	tmp, err := os.CreateTemp(filepath.Dir(path), filepath.Base(path)+".tmp*")
	if err != nil {
		return err
	}
	name := tmp.Name()
	defer os.Remove(name)
	if _, err = tmp.Write(data); err == nil {
		err = tmp.Sync()
	}
	if closeErr := tmp.Close(); err == nil {
		err = closeErr
	}
	if err != nil {
		return err
	}
	if err = os.Chmod(name, 0o600); err != nil && !errors.Is(err, os.ErrPermission) {
		return err
	}
	return os.Rename(name, path)
}
