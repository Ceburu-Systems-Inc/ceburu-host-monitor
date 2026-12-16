package snmp

import "strings"

type combine int

const (
	first combine = iota
	sum
	average
	maximum
)

type unit int

const (
	count unit = iota
	kilobytes
	megabytes
)

// source lists OIDs tried in order; the first that answers wins, which is how a profile prefers a modern
// column and falls back to a deprecated one. walk reads a table column, otherwise a scalar.
type source struct {
	oids    []string
	walk    bool
	combine combine
	unit    unit
}

func (s source) set() bool { return len(s.oids) > 0 }

type memorySources struct {
	total, used, free, percent source
	rowDescr, rowMatch         string
}

type diskSources struct {
	total, used, free, name source
	byPosition              bool
}

// profile declares where a platform keeps the resources HOST-RESOURCES-MIB does not answer for it. It
// only fills what HOST-RESOURCES left unset, and the first profile whose enterprise prefix matches wins.
type profile struct {
	name     string
	prefixes []string
	cpu      source
	memory   memorySources
	disk     diskSources
	load     source
}

func (p profile) matches(sysObjectID string) bool {
	if len(p.prefixes) == 0 {
		return true
	}
	oid := strings.TrimPrefix(sysObjectID, ".")
	for _, prefix := range p.prefixes {
		if strings.HasPrefix(oid, prefix) {
			return true
		}
	}
	return false
}

// The vendor OIDs the C++ agent ships as its default profiles, in its order; the UCD profile has no
// prefix and so catches every device the others did not claim.
var profiles = []profile{
	{
		name:     "cisco",
		prefixes: []string{"1.3.6.1.4.1.9."},
		// cpmCPUTotal5minRev, then the deprecated cpmCPUTotal5min for IOS that never filled the Rev table.
		cpu: source{oids: []string{".1.3.6.1.4.1.9.9.109.1.1.1.1.8", ".1.3.6.1.4.1.9.9.109.1.1.1.1.5"}, walk: true, combine: average},
		// ciscoMemoryPoolUsed/Free are per-pool byte counts, so the total is their sum.
		memory: memorySources{used: source{oids: []string{".1.3.6.1.4.1.9.9.48.1.1.1.5"}, walk: true, combine: sum}, free: source{oids: []string{".1.3.6.1.4.1.9.9.48.1.1.1.6"}, walk: true, combine: sum}},
		// ciscoFlashPartitionTable: the 64-bit Extended columns first, the 32-bit pair only for older boxes.
		// The index is chip.partition, two arcs, so rows pair by position.
		disk: diskSources{
			total:      source{oids: []string{".1.3.6.1.4.1.9.9.10.1.1.4.1.12", ".1.3.6.1.4.1.9.9.10.1.1.4.1.4"}, walk: true, combine: sum},
			free:       source{oids: []string{".1.3.6.1.4.1.9.9.10.1.1.4.1.13", ".1.3.6.1.4.1.9.9.10.1.1.4.1.5"}, walk: true, combine: sum},
			name:       source{oids: []string{".1.3.6.1.4.1.9.9.10.1.1.4.1.14"}, walk: true},
			byPosition: true,
		},
	},
	{
		name:     "juniper",
		prefixes: []string{"1.3.6.1.4.1.2636."},
		// The chassis row of jnxOperatingTable reads zero; the Routing Engine row has the real figures and its
		// index varies by platform, so it is matched on jnxOperatingDescr.
		memory: memorySources{
			percent:  source{oids: []string{".1.3.6.1.4.1.2636.3.1.13.1.11"}, walk: true},
			total:    source{oids: []string{".1.3.6.1.4.1.2636.3.1.13.1.15"}, walk: true, unit: megabytes},
			rowDescr: ".1.3.6.1.4.1.2636.3.1.13.1.5",
			rowMatch: "routing engine",
		},
	},
	{
		name:     "fortinet",
		prefixes: []string{"1.3.6.1.4.1.12356."},
		cpu:      source{oids: []string{".1.3.6.1.4.1.12356.101.4.1.3.0"}},
		memory:   memorySources{percent: source{oids: []string{".1.3.6.1.4.1.12356.101.4.1.4.0"}}},
		// fgSysDiskCapacity and fgSysDiskUsage report kilobytes although the MIB declares megabytes.
		disk: diskSources{total: source{oids: []string{".1.3.6.1.4.1.12356.101.4.1.5.0"}, unit: kilobytes}, used: source{oids: []string{".1.3.6.1.4.1.12356.101.4.1.6.0"}, unit: kilobytes}},
	},
	{
		name:     "hpe",
		prefixes: []string{"1.3.6.1.4.1.11."},
		// hpSwitchCpuStat, and hpLocalMem summed over the management slots.
		cpu: source{oids: []string{".1.3.6.1.4.1.11.2.14.11.5.1.9.6.1.0"}},
		memory: memorySources{
			total: source{oids: []string{".1.3.6.1.4.1.11.2.14.11.5.1.1.2.1.1.1.5"}, walk: true, combine: sum},
			free:  source{oids: []string{".1.3.6.1.4.1.11.2.14.11.5.1.1.2.1.1.1.6"}, walk: true, combine: sum},
			used:  source{oids: []string{".1.3.6.1.4.1.11.2.14.11.5.1.1.2.1.1.1.7"}, walk: true, combine: sum},
		},
	},
	{
		name: "ucd",
		memory: memorySources{
			total: source{oids: []string{".1.3.6.1.4.1.2021.4.5.0"}, unit: kilobytes},
			free:  source{oids: []string{".1.3.6.1.4.1.2021.4.6.0"}, unit: kilobytes},
		},
		disk: diskSources{
			total: source{oids: []string{".1.3.6.1.4.1.2021.9.1.6"}, walk: true, combine: sum, unit: kilobytes},
			used:  source{oids: []string{".1.3.6.1.4.1.2021.9.1.8"}, walk: true, combine: sum, unit: kilobytes},
			name:  source{oids: []string{".1.3.6.1.4.1.2021.9.1.2"}, walk: true},
		},
		// laLoad rows 1, 2 and 3 are the 1, 5 and 15 minute averages.
		load: source{oids: []string{".1.3.6.1.4.1.2021.10.1.3"}, walk: true},
	},
}

func profileFor(sysObjectID string) profile {
	for _, p := range profiles {
		if p.matches(sysObjectID) {
			return p
		}
	}
	return profile{}
}
