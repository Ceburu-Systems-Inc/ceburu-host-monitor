package transport

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"os/exec"
	"runtime"
	"strings"
	"testing"

	hostmonitor "github.com/Ceburu-Systems-Inc/ceburu-host-monitor"
)

func TestWMIRejectsNonCIMGroupsAndKeepsSecretsOffArguments(t *testing.T) {
	command := Command{Program: "powershell.exe", Args: []string{"-NoProfile", "-EncodedCommand", encodePowerShell("Get-CimInstance Win32_OperatingSystem")}, Stdin: []byte(`{"group":"system"}`)}
	wrapped, err := wmiCommand(hostmonitor.Target{Address: "host.example"}, command, Credential{Username: "USER-SECRET", Password: "PASSWORD-SECRET"})
	if err != nil {
		t.Fatal(err)
	}
	for _, arg := range wrapped.Args {
		if strings.Contains(arg, "SECRET") {
			t.Fatal("credential in process arguments")
		}
	}
	var envelope map[string]any
	if json.Unmarshal(wrapped.Stdin, &envelope) != nil || envelope["password"] != "PASSWORD-SECRET" {
		t.Fatal("credential missing from private stdin")
	}
	decoded, err := base64.StdEncoding.DecodeString(wrapped.Args[len(wrapped.Args)-1])
	if err != nil || len(decoded) == 0 {
		t.Fatal("wrapper must use encoded PowerShell")
	}
	command.Stdin = []byte(`{"group":"files"}`)
	if _, err := wmiCommand(hostmonitor.Target{Address: "host.example"}, command, Credential{Username: "u", Password: "p"}); err != ErrUnsupported {
		t.Fatal("non-CIM collector group accepted")
	}
}

func TestWMILoaderUsesRemoteDCOMSession(t *testing.T) {
	if _, err := exec.LookPath("powershell.exe"); err != nil {
		t.Skip("Windows PowerShell unavailable")
	}
	command := Command{Program: "powershell.exe", Args: []string{"-EncodedCommand", encodePowerShell(`Get-CimInstance Win32_OperatingSystem | ConvertTo-Json -Compress`)}, Stdin: []byte(`{"group":"system"}`)}
	wrapped, err := wmiCommand(hostmonitor.Target{Address: "target.example"}, command, Credential{Username: "user", Password: "secret"})
	if err != nil {
		t.Fatal(err)
	}
	fixture := `function New-CimSessionOption { param($Protocol) if($Protocol -ne 'Dcom'){throw 'wrong protocol'}; return 'DCOM' }
function New-CimSession { param($ComputerName,$Credential,$SessionOption,$OperationTimeoutSec) if($SessionOption -ne 'DCOM'){throw 'wrong session'}; return @{target=$ComputerName} }
function Remove-CimSession { param($session,$ErrorAction) }
New-Module -Name CimCmdlets -ScriptBlock {
 function Get-CimInstance { param($ClassName,$Filter,$Namespace,$CimSession) if(!$CimSession){throw 'local query'}; [pscustomobject]@{class=$ClassName;target=$CimSession.target} }
 Export-ModuleMember -Function Get-CimInstance
} | Import-Module
`
	wrapped.Args[len(wrapped.Args)-1] = encodePowerShell(fixture + strings.ReplaceAll(wmiLoader, "[Console]::Error.Write('CIM DCOM query failed')", "[Console]::Error.Write($_.Exception.ToString())"))
	out, err := runLocal(context.Background(), wrapped, 4096)
	if err != nil || string(out) != "{\"class\":\"Win32_OperatingSystem\",\"target\":\"target.example\"}\r\n" {
		t.Fatalf("DCOM fixture output %q error %v", out, err)
	}
}

func TestWinRMNeedsWindowsProbeAndPowerShell(t *testing.T) {
	command := Command{Program: "powershell.exe", Args: []string{"-NoProfile", "-EncodedCommand", encodePowerShell("1")}}
	if _, err := runWinRM(context.Background(), hostmonitor.Target{Address: "h", OS: "linux"}, command, 1024, Credential{Username: "u", Password: "p"}); !errors.Is(err, ErrUnsupported) {
		t.Fatalf("non-Windows target: %v", err)
	}
	if runtime.GOOS != "windows" {
		if _, err := runWinRM(context.Background(), hostmonitor.Target{Address: "h", OS: "windows"}, command, 1024, Credential{Username: "u", Password: "p"}); !errors.Is(err, ErrUnsupported) {
			t.Fatalf("non-Windows probe: %v", err)
		}
	}
	if _, err := decodePowerShell(Command{Program: "cmd.exe"}); !errors.Is(err, ErrUnsupported) {
		t.Fatal("non-PowerShell command accepted")
	}
}

func TestWinRMPortFollowsScheme(t *testing.T) {
	for name, c := range map[string]struct {
		target hostmonitor.Target
		port   int
	}{
		"default https": {hostmonitor.Target{Address: "h"}, 5986},
		"http":          {hostmonitor.Target{Address: "h", WinRM: hostmonitor.WinRMSettings{HTTP: true}}, 5985},
		"explicit port": {hostmonitor.Target{Address: "h", Port: 8443}, 8443},
		"http explicit": {hostmonitor.Target{Address: "h", Port: 8080, WinRM: hostmonitor.WinRMSettings{HTTP: true}}, 8080},
	} {
		if got := winRMPort(c.target); got != c.port {
			t.Errorf("%s: port %d", name, got)
		}
	}
}

func TestRemotingFailureCodes(t *testing.T) {
	for _, c := range []struct{ message, id, code string }{
		{"Access is denied.", "AccessDenied,PSSessionStateBroken", "credential_check_failed"},
		{"...must be added to the TrustedHosts configuration setting.", "PSSessionStateBroken", "winrm_untrusted_host"},
		{"The SSL certificate is signed by an unknown certificate authority.", "PSSessionStateBroken", "trust_failed"},
		{"The name could not be resolved", "PSSessionStateBroken", "dns_failed"},
		{"Connecting to remote server failed", "PSSessionStateBroken", "unreachable"},
	} {
		var ce *hostmonitor.CollectionError
		if err := remotingFailure(context.Background(), c.message, c.id); !errors.As(err, &ce) || ce.Code != c.code {
			t.Errorf("%q: %v want %s", c.message, err, c.code)
		}
	}
}
