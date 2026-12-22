package sweep

import (
	hostmonitor "github.com/Ceburu-Systems-Inc/ceburu-host-monitor"
	"github.com/Ceburu-Systems-Inc/ceburu-host-monitor/asset"
	"slices"
	"strconv"
	"strings"
)

// Guess is what the open ports and banners suggest a device is, and how to monitor it.
type Guess struct {
	OS        string `json:"os"`        // windows, linux, network, esxi or "" when unknown
	Transport string `json:"transport"` // ssh, winrm, wmi, snmp, vsphere or ""
	Port      int    `json:"port,omitempty"`
	// Class is set when the evidence names the kind of device, as the vSphere API does.
	Class asset.Class `json:"class,omitempty"`
	// Supported means a target can be built and logged in to automatically.
	Supported bool   `json:"supported"`
	Reason    string `json:"reason"`
	// MaybeNetwork marks a Linux guess resting on a bare OpenSSH banner: appliances (JunOS, PAN-OS, NAS
	// boxes) run OpenSSH and look the same as Linux on ports and banner alone, so SNMP is asked first.
	MaybeNetwork bool `json:"maybe_network,omitempty"`
}

// Classify guesses from evidence only. It is a starting point: a login that works is what confirms it.
func Classify(h Host, winrm hostmonitor.WinRMConfig) Guess {
	open := func(p int) bool { return slices.Contains(h.Open, p) }
	// The SSH port is whichever one greets with an SSH banner, so a server on 2222 is found too.
	sshPort := 22
	if !strings.HasPrefix(h.Banners[22], "SSH-") {
		for _, port := range h.Open { // Open is sorted, so the choice is stable
			if strings.HasPrefix(h.Banners[port], "SSH-") {
				sshPort = port
				break
			}
		}
	}
	hasSSH := open(sshPort)
	ssh := strings.ToLower(h.Banners[sshPort])
	web := strings.ToLower(h.Banners[443] + " " + h.Banners[5986] + " " + h.Banners[5985] + " " + h.Banners[80])
	switch {
	case h.VSphere == vsphereVCenter:
		return Guess{OS: "esxi", Transport: "vsphere", Class: asset.VirtualizationManager, Supported: true, Reason: "the vSphere API identifies a vCenter Server"}
	case h.VSphere == vsphereESXi:
		return Guess{OS: "esxi", Transport: "vsphere", Class: asset.Hypervisor, Supported: true, Reason: "the vSphere API identifies an ESXi host"}
	case strings.Contains(web, "esxi") || (open(902) && open(443)):
		return Guess{OS: "esxi", Transport: "vsphere", Reason: "VMware ports/certificate; add a vsphere target by hand", Supported: false}
	case winrm.UseSSL && open(5986):
		return Guess{OS: "windows", Transport: "winrm", Port: 5986, Supported: true, Reason: "WinRM HTTPS (5986) is open"}
	case !winrm.UseSSL && open(5985):
		return Guess{OS: "windows", Transport: "winrm", Port: 5985, Supported: true, Reason: "WinRM HTTP (5985) is open and winrm.use_ssl is false"}
	case open(135):
		return Guess{OS: "windows", Transport: "wmi", Supported: true, Reason: "RPC (135) is open"}
	case hasSSH && isNetworkBanner(ssh):
		return Guess{OS: "network", Transport: "snmp", Supported: true, Reason: "SSH banner looks like network gear; SNMP credentials decide"}
	case hasSSH && strings.Contains(ssh, "for_windows"):
		return Guess{OS: "windows", Reason: "Windows OpenSSH only; enable WinRM HTTPS (5986)", Supported: false}
	case hasSSH:
		return Guess{OS: "linux", Transport: "ssh", Port: sshPort, Supported: true, Reason: "SSH (" + strconv.Itoa(sshPort) + ") is open", MaybeNetwork: bareOpenSSH(ssh)}
	case !winrm.UseSSL && open(5986):
		return Guess{OS: "windows", Reason: "WinRM HTTPS (5986) is open but winrm.use_ssl is false; set it to true", Supported: false}
	case open(5985) || strings.Contains(web, "microsoft-httpapi"):
		return Guess{OS: "windows", Reason: "WinRM is HTTP-only (5985); enable WinRM HTTPS (5986) or set winrm.use_ssl to false", Supported: false}
	case open(445) || open(3389):
		return Guess{OS: "windows", Reason: "SMB/RDP open but no remote-management port", Supported: false}
	case len(h.Open) > 0:
		return Guess{Reason: "open ports do not identify the device"}
	}
	return Guess{Reason: "no probed port is open"}
}

func isNetworkBanner(banner string) bool {
	for _, word := range []string{"cisco", "fortissh", "rosssh", "comware", "huawei", "juniper", "arista", "ubnt", "mikrotik", "paloalto", "force10", "hp-switch", "netscreen"} {
		if strings.Contains(banner, word) {
			return true
		}
	}
	return false
}

// bareOpenSSH reports an OpenSSH banner that names no Linux distribution. Real Linux servers mostly stamp
// theirs (Ubuntu, Debian, ...), so a bare banner is weak evidence of an appliance. Without a banner there
// is no evidence either way.
func bareOpenSSH(banner string) bool {
	if !strings.Contains(banner, "openssh") {
		return false
	}
	for _, distro := range []string{"ubuntu", "debian", "centos", "rhel", "red hat", "fedora", "suse", "alpine", "rocky", "almalinux", "raspbian", "amzn", "amazon", "oracle", "gentoo", "arch"} {
		if strings.Contains(banner, distro) {
			return false
		}
	}
	return true
}
