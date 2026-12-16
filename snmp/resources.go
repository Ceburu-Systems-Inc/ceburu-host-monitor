package snmp

import (
	"errors"
	"math"
	"sort"
	"strconv"
	"strings"

	"github.com/gosnmp/gosnmp"
)

const (
	maxRows           = 256
	hrProcessorCPU    = ".1.3.6.1.2.1.25.3.3.1.2"
	hrStorageRoot     = ".1.3.6.1.2.1.25.2.3.1"
	sysObjectID       = ".1.3.6.1.2.1.1.2.0"
	hrStorageType     = "1.3.6.1.2.1.25.2.1."
	hrSystemProcesses = ".1.3.6.1.2.1.25.1.6.0"
	ipAdEntIfIndex    = ".1.3.6.1.2.1.4.20.1.2"
)

type row struct {
	index string
	pdu   gosnmp.SnmpPDU
}

var errRowLimit = errors.New("row limit")

// walkRows reads one column under root, keyed by the index arcs that follow it. Rows past maxRows are
// dropped and reported as truncated, so a huge table cannot exhaust the poll.
func walkRows(client *gosnmp.GoSNMP, root string) (rows []row, truncated bool, err error) {
	err = client.BulkWalk(root, func(p gosnmp.SnmpPDU) error {
		switch p.Type {
		case gosnmp.NoSuchObject, gosnmp.NoSuchInstance, gosnmp.EndOfMibView, gosnmp.Null:
			return nil
		}
		if len(rows) >= maxRows {
			truncated = true
			return errRowLimit
		}
		rows = append(rows, row{strings.TrimPrefix(p.Name, root+"."), p})
		return nil
	})
	if errors.Is(err, errRowLimit) {
		err = nil
	}
	return
}

func getScalar(client *gosnmp.GoSNMP, oid string) (gosnmp.SnmpPDU, bool) {
	packet, err := client.Get([]string{oid})
	if err != nil || packet.Error != gosnmp.NoError || len(packet.Variables) != 1 {
		return gosnmp.SnmpPDU{}, false
	}
	switch p := packet.Variables[0]; p.Type {
	case gosnmp.NoSuchObject, gosnmp.NoSuchInstance, gosnmp.EndOfMibView, gosnmp.Null:
		return gosnmp.SnmpPDU{}, false
	default:
		return p, true
	}
}

// decimal reads a gauge, counter or integer, and the decimal text some agents return for fractions (UCD laLoad).
func decimal(p gosnmp.SnmpPDU) (float64, bool) {
	if v, ok := number(p); ok {
		return v, true
	}
	if b, ok := p.Value.([]byte); ok {
		v, err := strconv.ParseFloat(strings.TrimSpace(string(b)), 64)
		return v, err == nil && !math.IsNaN(v) && !math.IsInf(v, 0)
	}
	return 0, false
}

func readSource(client *gosnmp.GoSNMP, s source) (rows []row, truncated bool, err error) {
	for _, oid := range s.oids {
		if s.walk {
			rows, truncated, err = walkRows(client, oid)
			if err != nil {
				return nil, false, err
			}
			if len(rows) > 0 {
				return
			}
		} else if p, ok := getScalar(client, oid); ok {
			return []row{{"", p}}, false, nil
		}
	}
	return nil, false, nil
}

func fold(rows []row, c combine) float64 {
	if len(rows) == 0 {
		return 0
	}
	var total, peak float64
	for _, r := range rows {
		v, _ := decimal(r.pdu)
		total += v
		peak = math.Max(peak, v)
	}
	switch c {
	case first:
		v, _ := decimal(rows[0].pdu)
		return v
	case maximum:
		return peak
	case average:
		return total / float64(len(rows))
	}
	return total
}

// bytesOf scales a reading to bytes; a non-positive value is not a quantity (a wrapped counter reads negative).
func bytesOf(v float64, u unit) float64 {
	if v <= 0 {
		return 0
	}
	switch u {
	case kilobytes:
		return math.Floor(v * 1024)
	case megabytes:
		return math.Floor(v * 1024 * 1024)
	}
	return math.Floor(v)
}

type storage struct {
	index, descr string
	kind         int
	total, used  float64
}

// readStorage reads hrStorageTable. Rows that cannot describe a real quantity (a negative "unknown"
// sentinel or a wrapped counter, or more used than exists) are dropped and counted, since one such row
// would poison every total.
func readStorage(client *gosnmp.GoSNMP) (rows []storage, rejected int, partial bool, err error) {
	columns := map[string]map[string]gosnmp.SnmpPDU{}
	for _, c := range []string{"2", "3", "4", "5", "6"} {
		walked, truncated, e := walkRows(client, hrStorageRoot+"."+c)
		if e != nil {
			return nil, 0, true, e
		}
		partial = partial || truncated
		columns[c] = map[string]gosnmp.SnmpPDU{}
		for _, r := range walked {
			columns[c][r.index] = r.pdu
		}
	}
	indices := make([]string, 0, len(columns["5"]))
	for index := range columns["5"] {
		indices = append(indices, index)
	}
	sort.Slice(indices, func(i, j int) bool { return numericLess(indices[i], indices[j]) })
	for _, index := range indices {
		size, okSize := number(columns["5"][index])
		used, okUsed := number(columns["6"][index])
		units, okUnits := number(columns["4"][index])
		if !okSize || size == 0 {
			continue
		}
		if !okUsed || !okUnits || size < 0 || used < 0 || units < 0 || used > size {
			rejected++
			continue
		}
		if units == 0 {
			units = 1
		}
		s := storage{index: index, total: size * units, used: used * units}
		if d, ok := columns["3"][index]; ok {
			s.descr = strings.TrimSpace(stringValue(d))
		}
		if oid, ok := columns["2"][index].Value.(string); ok {
			if tail, found := strings.CutPrefix(strings.TrimPrefix(oid, "."), hrStorageType); found {
				s.kind, _ = strconv.Atoi(tail)
			}
		}
		rows = append(rows, s)
	}
	return
}

func numericLess(a, b string) bool {
	x, ea := strconv.ParseUint(a, 10, 64)
	y, eb := strconv.ParseUint(b, 10, 64)
	if ea == nil && eb == nil {
		return x < y
	}
	return a < b
}

const (
	storageRAM       = 2
	storageVirtual   = 3
	storageFixedDisk = 4
)

// vendorTier fills the metrics HOST-RESOURCES-MIB did not answer, from the profile that claims the device.
type vendorTier struct {
	client  *gosnmp.GoSNMP
	p       profile
	partial bool
}

func (v *vendorTier) read(s source) []row {
	rows, truncated, err := readSource(v.client, s)
	v.partial = v.partial || truncated || err != nil
	return rows
}

func keepIndex(rows []row, index string) []row {
	if index == "" {
		return rows
	}
	var kept []row
	for _, r := range rows {
		if r.index == index {
			kept = append(kept, r)
		}
	}
	if len(kept) == 0 {
		return rows
	}
	return kept
}

// selectedIndex is the row of a multi-element table that carries the real numbers: the one whose
// description matches, else the first reporting a non-zero value, because container rows read zero.
func (v *vendorTier) selectedIndex(m memorySources, probe []row) string {
	if m.rowDescr != "" {
		walked, truncated, err := walkRows(v.client, m.rowDescr)
		v.partial = v.partial || truncated || err != nil
		for _, r := range walked {
			if strings.Contains(strings.ToLower(stringValue(r.pdu)), m.rowMatch) {
				return r.index
			}
		}
	}
	for _, r := range probe {
		if value, _ := decimal(r.pdu); value > 0 {
			return r.index
		}
	}
	return ""
}

func (v *vendorTier) cpu() (float64, bool) {
	if !v.p.cpu.set() {
		return 0, false
	}
	rows := v.read(v.p.cpu)
	if len(rows) == 0 {
		return 0, false
	}
	return fold(rows, v.p.cpu.combine), true
}

type memoryReading struct{ total, used, percent float64 }

func (v *vendorTier) memory() (memoryReading, bool) {
	m := v.p.memory
	totalRows, usedRows, freeRows, percentRows := v.read(m.total), v.read(m.used), v.read(m.free), v.read(m.percent)
	if m.rowDescr != "" {
		probe := percentRows
		if len(probe) == 0 {
			probe = totalRows
		}
		index := v.selectedIndex(m, probe)
		totalRows, usedRows, freeRows, percentRows = keepIndex(totalRows, index), keepIndex(usedRows, index), keepIndex(freeRows, index), keepIndex(percentRows, index)
	}
	total := bytesOf(fold(totalRows, m.total.combine), m.total.unit)
	used := bytesOf(fold(usedRows, m.used.combine), m.used.unit)
	free := bytesOf(fold(freeRows, m.free.combine), m.free.unit)
	percent := fold(percentRows, m.percent.combine)
	// Any two of total, used and free determine the third.
	if total == 0 && used > 0 && free > 0 {
		total = used + free
	}
	if used == 0 && total > 0 && free > 0 && total > free {
		used = total - free
	}
	if used == 0 && total > 0 && percent > 0 {
		used = math.Floor(total * percent / 100)
	}
	if total > 0 {
		return memoryReading{total: total, used: used}, true
	}
	if percent > 0 {
		return memoryReading{percent: percent}, true
	}
	return memoryReading{}, false
}

func (v *vendorTier) loadAverages() map[string]float64 {
	if !v.p.load.set() {
		return nil
	}
	out := map[string]float64{}
	for _, r := range v.read(v.p.load) {
		if value, ok := decimal(r.pdu); ok {
			switch r.index {
			case "1":
				out["load_1"] = value
			case "2":
				out["load_5"] = value
			case "3":
				out["load_15"] = value
			}
		}
	}
	return out
}

type disk struct {
	name        string
	total, used float64
}

func (v *vendorTier) disks() (out []disk, rejected int) {
	d := v.p.disk
	if !d.total.set() {
		return nil, 0
	}
	totals, used, free, names := v.read(d.total), v.read(d.used), v.read(d.free), v.read(d.name)
	pick := func(rows []row, position int, index string) (row, bool) {
		if d.byPosition {
			if position < len(rows) {
				return rows[position], true
			}
			return row{}, false
		}
		for _, r := range rows {
			if r.index == index {
				return r, true
			}
		}
		return row{}, false
	}
	for i, t := range totals {
		usedRow, hasUsed := pick(used, i, t.index)
		freeRow, hasFree := pick(free, i, t.index)
		nameRow, hasName := pick(names, i, t.index)
		rawTotal, _ := decimal(t.pdu)
		rawUsed, _ := decimal(usedRow.pdu)
		rawFree, _ := decimal(freeRow.pdu)
		if rawTotal < 0 || hasUsed && rawUsed < 0 || hasFree && rawFree < 0 {
			rejected++
			continue
		}
		total := bytesOf(rawTotal, d.total.unit)
		if total == 0 {
			continue
		}
		var usedBytes float64
		if hasUsed {
			usedBytes = bytesOf(rawUsed, d.used.unit)
		} else if hasFree {
			if freeBytes := bytesOf(rawFree, d.free.unit); total > freeBytes {
				usedBytes = total - freeBytes
			}
		}
		if usedBytes > total {
			rejected++
			continue
		}
		name := ""
		if hasName {
			name = strings.TrimSpace(stringValue(nameRow.pdu))
		}
		out = append(out, disk{name, total, usedBytes})
	}
	return
}
