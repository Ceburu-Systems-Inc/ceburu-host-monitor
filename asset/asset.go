// Package asset supplies one vocabulary for discovered and monitored devices.
package asset

import (
	"strings"
	"unicode"
)

type Class string

const (
	Unknown          Class = "unknown"
	Server           Class = "server"
	Workstation      Class = "workstation"
	DomainController Class = "domain_controller"
	NetworkDevice    Class = "network_device"
	Firewall         Class = "firewall"
	Wireless         Class = "wireless"
	Printer          Class = "printer"
	IoT              Class = "iot"
	Hypervisor       Class = "hypervisor"
	VirtualMachine   Class = "virtual_machine"
	// VirtualizationManager is a vCenter Server.
	VirtualizationManager Class = "virtualization_manager"
)

type Evidence struct {
	Source        string `json:"source"`
	Authenticated bool   `json:"authenticated"`
	Detail        string `json:"detail,omitempty"`
}

type Identifier struct {
	Kind      string   `json:"kind"`
	Value     string   `json:"value"`
	Namespace string   `json:"namespace,omitempty"`
	Evidence  Evidence `json:"evidence"`
}

type Asset struct {
	ID             string       `json:"id"`
	IdentityStatus string       `json:"identity_status"` // durable or provisional
	Addresses      []string     `json:"addresses,omitempty"`
	Hostnames      []string     `json:"hostnames,omitempty"`
	Identifiers    []Identifier `json:"identifiers,omitempty"`
	Class          Class        `json:"class"`
	ClassEvidence  Evidence     `json:"class_evidence"`
	OS             string       `json:"os,omitempty"`
	OSEvidence     Evidence     `json:"os_evidence"`
	Sources        []string     `json:"sources,omitempty"`
}

func Normalize(value string) Class {
	key := strings.Map(func(r rune) rune {
		if unicode.IsLetter(r) || unicode.IsDigit(r) {
			return unicode.ToLower(r)
		}
		return -1
	}, value)
	switch {
	case strings.Contains(key, "domaincontroller"):
		return DomainController
	case key == "hypervisor" || key == "vmwareesxi" || key == "esxi" || key == "hyperv" || key == "kvm":
		return Hypervisor
	case key == "virtualmachine" || key == "vm":
		return VirtualMachine
	case key == "virtualizationmanager" || key == "vcenter":
		return VirtualizationManager
	case strings.Contains(key, "firewall"):
		return Firewall
	case strings.Contains(key, "wireless") || key == "accesspoint" || key == "wifiap":
		return Wireless
	case key == "printeriotappliance":
		return IoT
	case strings.Contains(key, "printer"):
		return Printer
	case strings.Contains(key, "workstation"):
		return Workstation
	case key == "server" || key == "windowsserver" || key == "linuxserver" || key == "serverbmc" || key == "serverapp" || key == "mailftpserver":
		return Server
	case strings.Contains(key, "router") || key == "networkdevice" || key == "networkcontroller" || key == "switch" || key == "managedswitch" || key == "gateway":
		return NetworkDevice
	case strings.Contains(key, "iot") || strings.Contains(key, "camera") || strings.Contains(key, "media") || strings.Contains(key, "buildingautomation") || strings.Contains(key, "voip") || strings.Contains(key, "sipdevice") || strings.Contains(key, "apple") || strings.Contains(key, "raspberrypi") || key == "nas" || key == "upnpdevice" || key == "scanner":
		return IoT
	}
	return Unknown
}
