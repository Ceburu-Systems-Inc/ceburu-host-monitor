package snmp

import (
	"regexp"
	"strings"

	"github.com/gosnmp/gosnmp"
)

const (
	entPhysicalClass       = ".1.3.6.1.2.1.47.1.1.1.1.5"
	entPhysicalSoftwareRev = ".1.3.6.1.2.1.47.1.1.1.1.10"
	entPhysicalSerialNum   = ".1.3.6.1.2.1.47.1.1.1.1.11"
	entPhysicalMfgName     = ".1.3.6.1.2.1.47.1.1.1.1.12"
	entPhysicalModelName   = ".1.3.6.1.2.1.47.1.1.1.1.13"
	entClassChassis        = 3
	entClassModule         = 9
	maxEntityRows          = 128
)

type identity struct{ manufacturer, model, serial, version string }

// chassisIndex is the ENTITY-MIB row describing the device itself: the chassis, else the first module, so
// a stack reports the box rather than a container row whose fields are blank.
func chassisIndex(client *gosnmp.GoSNMP) (string, bool, error) {
	rows, truncated, err := walkRows(client, entPhysicalClass)
	if err != nil {
		return "", false, err
	}
	module := ""
	for _, r := range rows {
		class, _ := number(r.pdu)
		if int(class) == entClassChassis {
			return r.index, truncated, nil
		}
		if int(class) == entClassModule && module == "" {
			module = r.index
		}
	}
	return module, truncated, nil
}

// entityText reads one ENTITY-MIB column: the chassis row when it has a value, else the first row that does.
func entityText(client *gosnmp.GoSNMP, column, chassis string) (string, bool, error) {
	rows, truncated, err := walkRows(client, column)
	if err != nil {
		return "", false, err
	}
	fallback := ""
	for _, r := range rows {
		text := strings.TrimSpace(stringValue(r.pdu))
		if text == "" {
			continue
		}
		if r.index == chassis {
			return text, truncated, nil
		}
		if fallback == "" {
			fallback = text
		}
	}
	return fallback, truncated, nil
}

// readIdentity resolves manufacturer, model, serial and software version from the vendor-neutral
// ENTITY-MIB. A device without the table answers the first walk with nothing, so the rest are skipped.
func readIdentity(client *gosnmp.GoSNMP) (id identity, partial bool, err error) {
	chassis, truncated, err := chassisIndex(client)
	if err != nil || chassis == "" {
		return id, truncated, err
	}
	partial = truncated
	for _, f := range []struct {
		column string
		into   *string
	}{{entPhysicalMfgName, &id.manufacturer}, {entPhysicalModelName, &id.model}, {entPhysicalSerialNum, &id.serial}, {entPhysicalSoftwareRev, &id.version}} {
		text, truncated, e := entityText(client, f.column, chassis)
		if e != nil {
			return id, true, e
		}
		partial = partial || truncated
		*f.into = text
	}
	return id, partial, nil
}

var descriptionVersion = regexp.MustCompile(`(?i)version\s+([^\s,;]+)`)

// osFromDescription takes the platform name from the first line of sysDescr and, when ENTITY-MIB gave no
// software revision, the "Version x.y" that several vendors put in it.
func osFromDescription(description string) (name, version string) {
	line, _, _ := strings.Cut(strings.TrimSpace(description), "\n")
	name = strings.TrimSpace(line)
	if len(name) > 128 {
		name = strings.TrimSpace(strings.ToValidUTF8(name[:128], ""))
	}
	if m := descriptionVersion.FindStringSubmatch(description); m != nil {
		version = m[1]
	}
	return
}
