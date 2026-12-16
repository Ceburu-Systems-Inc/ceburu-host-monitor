package asset

import "testing"

func TestNormalizeScannerAndAgentClasses(t *testing.T) {
	for value, want := range map[string]Class{
		"Windows Server": Server, "LinuxServer": Server,
		"WindowsWorkstation": Workstation, "Linux Workstation": Workstation,
		"DomainController": DomainController, "Network Device": NetworkDevice,
		"Router / ISP Gateway": NetworkDevice, "Firewall": Firewall,
		"WirelessInfrastructure": Wireless, "PrinterIoTAppliance": IoT,
		"Printer": Printer, "IP Camera": IoT, "Virtual Machine": VirtualMachine,
		"VMware ESXi": Hypervisor, "Windows Host": Unknown, "new guessed label": Unknown,
		"Server (BMC)": Server, "Server/App": Server, "Mail/FTP Server": Server,
		"Network Controller": NetworkDevice, "Raspberry Pi": IoT,
	} {
		if got := Normalize(value); got != want {
			t.Errorf("%q: got %s, want %s", value, got, want)
		}
	}
}
