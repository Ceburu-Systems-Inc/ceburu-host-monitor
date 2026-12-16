package sweep

import (
	"encoding/csv"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"os"
	"strings"
)

// Hint is what the operator said about one listed host. Discovery's own findings always win: a hint
// fills only what discovery could not find, and a disagreement is flagged, never resolved.
type Hint struct {
	IP        string
	MAC       string // 12 lowercase hex digits, or empty
	OSName    string
	MachineID string
}

// ImportList is the parsed file, keyed by address for constant-time lookups.
type ImportList struct {
	Hints      map[string]Hint
	Order      []string // addresses in file order
	Rejected   int      // rows that were not usable
	Duplicates int      // rows repeating an address, MAC or machine id already seen
	Problems   []string // the first few reasons, for the log
}

// ReadImportFile loads the list. It returns an error when the file cannot be read or holds no usable
// row; the caller must then do nothing for this sweep, because acting on a broken file would forget
// every listed host.
func ReadImportFile(path string, max int) (*ImportList, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	list, err := ParseImport(io.LimitReader(f, 256<<20), max)
	if err != nil {
		return nil, fmt.Errorf("import file %s: %w", path, err)
	}
	return list, nil
}

// ParseImport reads CSV with an optional header (columns in any order), skips blank lines and lines
// starting with '#', and accepts quoted fields. Every row must be one IPv4 address: a CIDR, a range or
// a host name is rejected, because the list is not a way to declare ranges.
func ParseImport(r io.Reader, max int) (*ImportList, error) {
	reader := csv.NewReader(r)
	reader.Comment, reader.FieldsPerRecord, reader.TrimLeadingSpace = '#', -1, true
	list := &ImportList{Hints: map[string]Hint{}}
	column := map[string]int{"ip": 0, "mac": 1, "os_name": 2, "machine_id": 3}
	macOwner, idOwner := map[string]string{}, map[string]string{}
	problem := func(format string, args ...any) {
		if len(list.Problems) < 5 {
			list.Problems = append(list.Problems, fmt.Sprintf(format, args...))
		}
	}
	first := true
	for {
		row, err := reader.Read()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			list.Rejected++
			problem("%v", err)
			continue
		}
		for i := range row {
			row[i] = strings.TrimSpace(strings.TrimPrefix(row[i], "\xef\xbb\xbf"))
		}
		if first {
			first = false
			if isHeader(row) {
				column = map[string]int{}
				for i, name := range row {
					column[strings.ToLower(name)] = i
				}
				continue
			}
		}
		field := func(name string) string {
			if i, ok := column[name]; ok && i < len(row) {
				return row[i]
			}
			return ""
		}
		addr, err := netip.ParseAddr(field("ip"))
		if err != nil || !addr.Is4() {
			list.Rejected++
			problem("%q is not a single IPv4 address", field("ip"))
			continue
		}
		ip := addr.String()
		if _, dup := list.Hints[ip]; dup {
			list.Duplicates++
			continue
		}
		hint := Hint{IP: ip, OSName: limit(field("os_name"), 100), MAC: NormalizeMAC(field("mac")), MachineID: limit(field("machine_id"), 100)}
		// One MAC or machine id cannot belong to two hosts; the later row loses the claim, not the host.
		if hint.MAC != "" {
			if owner, taken := macOwner[hint.MAC]; taken {
				list.Duplicates++
				problem("mac %s is listed for both %s and %s", hint.MAC, owner, ip)
				hint.MAC = ""
			} else {
				macOwner[hint.MAC] = ip
			}
		}
		if id := strings.ToLower(hint.MachineID); id != "" {
			if owner, taken := idOwner[id]; taken {
				list.Duplicates++
				problem("machine id %s is listed for both %s and %s", id, owner, ip)
				hint.MachineID = ""
			} else {
				idOwner[id] = ip
			}
		}
		if len(list.Hints) >= max {
			return nil, fmt.Errorf("more than max_hosts (%d) listed hosts", max)
		}
		list.Hints[ip] = hint
		list.Order = append(list.Order, ip)
	}
	if len(list.Hints) == 0 {
		return nil, errors.New("no usable rows")
	}
	return list, nil
}

func isHeader(row []string) bool {
	for _, name := range row {
		switch strings.ToLower(name) {
		case "ip", "mac", "os_name", "machine_id":
			return true
		}
	}
	return false
}

// NormalizeMAC turns aa:bb:cc:dd:ee:ff, AA-BB-CC-DD-EE-FF and aabb.ccdd.eeff into aabbccddeeff, and
// returns "" for anything that is not exactly twelve hex digits.
func NormalizeMAC(raw string) string {
	var b strings.Builder
	for _, c := range strings.ToLower(raw) {
		switch {
		case c == ':' || c == '-' || c == '.' || c == ' ':
		case c >= '0' && c <= '9' || c >= 'a' && c <= 'f':
			b.WriteRune(c)
		default:
			return ""
		}
	}
	if b.Len() != 12 {
		return ""
	}
	return b.String()
}

func limit(s string, n int) string {
	if len(s) > n {
		return s[:n]
	}
	return s
}

// osFromName maps what a person writes ("Windows Server 2019", "Ubuntu 22.04") to a target OS.
func osFromName(name string) string {
	n := strings.ToLower(name)
	switch {
	case strings.Contains(n, "windows"):
		return "windows"
	case strings.Contains(n, "esxi") || strings.Contains(n, "vmware"):
		return "esxi"
	case strings.Contains(n, "cisco") || strings.Contains(n, "switch") || strings.Contains(n, "router") || strings.Contains(n, "firewall"):
		return "network"
	}
	for _, word := range []string{"linux", "ubuntu", "debian", "centos", "red hat", "rhel", "suse", "rocky", "alma", "fedora", "oracle"} {
		if strings.Contains(n, word) {
			return "linux"
		}
	}
	return ""
}

// sameMachineID compares ids ignoring case, braces and dashes, so a registry GUID matches its braced form.
func sameMachineID(a, b string) bool {
	clean := func(s string) string {
		return strings.NewReplacer("{", "", "}", "", "-", "").Replace(strings.ToLower(strings.TrimSpace(s)))
	}
	return clean(a) != "" && clean(a) == clean(b)
}
