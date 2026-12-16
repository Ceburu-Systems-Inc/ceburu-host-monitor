package hostmonitor

import (
	"errors"
	"fmt"
	"net/netip"
	"strings"
)

// exclude_devices keeps devices out of monitoring without deleting them: an excluded device is never
// collected from or logged in to, and reports the status "ignored" so the backend can tell an operator's
// choice from a device the monitor could not reach. An entry is one of
//
//	exact       an IP, hostname or target id, compared without case
//	wildcard    "printer-*", "*.lab.internal", "10.0.1.?" (* any run, ? one character)
//	IPv4 CIDR   "10.0.0.0/24", applied to IP addresses only

const maxExcludeDevices = 10000

// ValidateExcludeDevices rejects empty entries and CIDRs that do not parse.
func ValidateExcludeDevices(patterns []string) error {
	if len(patterns) > maxExcludeDevices {
		return fmt.Errorf("exclude_devices has more than %d entries", maxExcludeDevices)
	}
	for _, pattern := range patterns {
		pattern = strings.TrimSpace(pattern)
		if pattern == "" || len(pattern) > 256 {
			return errors.New("exclude_devices entries must be 1-256 characters")
		}
		if strings.Contains(pattern, "/") {
			if prefix, err := netip.ParsePrefix(pattern); err != nil || !prefix.Addr().Is4() {
				return fmt.Errorf("exclude_devices entry %q is not an IPv4 CIDR", pattern)
			}
		}
	}
	return nil
}

// MatchesDevice reports whether any pattern matches any of the device's identifiers (IP, hostname, target id;
// empty ones are skipped).
func MatchesDevice(patterns []string, identifiers ...string) bool {
	for _, pattern := range patterns {
		pattern = strings.TrimSpace(pattern)
		if pattern == "" {
			continue
		}
		prefix, isCIDR := netip.Prefix{}, strings.Contains(pattern, "/")
		if isCIDR {
			var err error
			if prefix, err = netip.ParsePrefix(pattern); err != nil {
				continue
			}
		}
		for _, id := range identifiers {
			id = strings.TrimSpace(id)
			switch {
			case id == "":
			case isCIDR:
				if addr, err := netip.ParseAddr(id); err == nil && prefix.Contains(addr) {
					return true
				}
			case strings.ContainsAny(pattern, "*?"):
				if wildcard(strings.ToLower(pattern), strings.ToLower(id)) {
					return true
				}
			case strings.EqualFold(pattern, id):
				return true
			}
		}
	}
	return false
}

// wildcard matches s against a pattern where * is any run of characters and ? is exactly one.
func wildcard(pattern, s string) bool {
	p, i, star, mark := 0, 0, -1, 0
	for i < len(s) {
		switch {
		case p < len(pattern) && (pattern[p] == '?' || pattern[p] == s[i]):
			p, i = p+1, i+1
		case p < len(pattern) && pattern[p] == '*':
			star, mark, p = p, i, p+1
		case star >= 0:
			mark++
			p, i = star+1, mark
		default:
			return false
		}
	}
	for p < len(pattern) && pattern[p] == '*' {
		p++
	}
	return p == len(pattern)
}

// Excluded reports whether the config keeps this target out of monitoring.
func (c Config) Excluded(t Target) bool {
	return MatchesDevice(c.ExcludeDevices, t.ID, t.Address, t.Labels["hostname"])
}
