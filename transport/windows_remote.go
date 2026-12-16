package transport

import (
	"context"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"runtime"
	"strings"
	"unicode/utf16"

	hostmonitor "github.com/Ceburu-Systems-Inc/ceburu-host-monitor"
)

// WinRM is reached one way only: the probe, which must run on Windows, starts powershell.exe and
// opens a native PowerShell remoting session (Invoke-Command -Authentication Negotiate) to the
// target, the same way the C++ agent does. PowerShell seals its own messages, so the target needs no
// AllowUnencrypted setting over HTTP, and HTTPS (5986) works the same way with the certificate checked
// by Windows. winrm.use_ssl picks the scheme and winrm.certificate_validation the certificate checks.
// A session over HTTP to an address needs that address in the probe's WinRM TrustedHosts list unless
// both machines share a domain; HTTPS does not.

// winRMPort is the target's port, or the default for its scheme: 5986 HTTPS, 5985 HTTP.
func winRMPort(target hostmonitor.Target) int {
	switch {
	case target.Port != 0:
		return target.Port
	case target.WinRM.HTTP:
		return 5985
	}
	return 5986
}

func encodePowerShell(script string) string {
	units := utf16.Encode([]rune(script))
	data := make([]byte, len(units)*2)
	for i, u := range units {
		binary.LittleEndian.PutUint16(data[i*2:], u)
	}
	return base64.StdEncoding.EncodeToString(data)
}

func decodePowerShell(command Command) (string, error) {
	if !strings.EqualFold(command.Program, "powershell.exe") && !strings.EqualFold(command.Program, "powershell") {
		return "", ErrUnsupported
	}
	for i, arg := range command.Args {
		if strings.EqualFold(arg, "-EncodedCommand") && i == len(command.Args)-2 {
			data, err := base64.StdEncoding.DecodeString(command.Args[i+1])
			if err != nil || len(data)%2 != 0 {
				return "", ErrCommand
			}
			units := make([]uint16, len(data)/2)
			for n := range units {
				units[n] = binary.LittleEndian.Uint16(data[n*2:])
			}
			return string(utf16.Decode(units)), nil
		}
		if !strings.EqualFold(arg, "-NoLogo") && !strings.EqualFold(arg, "-NoProfile") && !strings.EqualFold(arg, "-NonInteractive") {
			return "", ErrUnsupported
		}
	}
	return "", ErrUnsupported
}

// runWinRM runs a PowerShell command on a Windows target over PowerShell remoting. It needs the probe
// itself to run on Windows.
func runWinRM(ctx context.Context, target hostmonitor.Target, command Command, max int, c Credential) ([]byte, error) {
	if target.OS != "" && target.OS != "windows" {
		return nil, ErrUnsupported
	}
	if runtime.GOOS != "windows" {
		return nil, ErrUnsupported // WinRM targets are reached through the probe's own Windows PowerShell
	}
	if c.Username == "" || c.Password == "" {
		return nil, ErrCredentials
	}
	script, err := decodePowerShell(command)
	if err != nil {
		return nil, err
	}
	input, err := json.Marshal(struct {
		Address    string `json:"address"`
		Port       int    `json:"port"`
		UseSSL     bool   `json:"use_ssl"`
		SkipVerify bool   `json:"skip_verify"`
		Username   string `json:"username"`
		Password   string `json:"password"`
		Script     string `json:"script"`
		Input      []byte `json:"input"`
	}{target.Address, winRMPort(target), !target.WinRM.HTTP, target.WinRM.SkipVerify, c.Username, c.Password, script, command.Stdin})
	if err != nil {
		return nil, ErrCommand
	}
	wrapped := Command{Program: "powershell.exe", Args: []string{"-NoLogo", "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-EncodedCommand", encodePowerShell(psRemotingLoader)}, Stdin: input, SeparateStderr: command.SeparateStderr}
	out, err := runLocal(ctx, wrapped, max)
	if err != nil {
		return out, err
	}
	// The loader reports a session that could not be opened or kept as {"error":..,"remoting_id":..}; a
	// collector's own error has no remoting_id and goes to the caller unchanged.
	var failed struct {
		Error string `json:"error"`
		ID    string `json:"remoting_id"`
	}
	if len(out) < 4096 && json.Unmarshal(out, &failed) == nil && failed.ID != "" {
		return nil, remotingFailure(ctx, failed.Error, failed.ID)
	}
	return out, nil
}

// remotingFailure turns a PowerShell remoting error into a health code. The error id is stable across
// Windows languages; the message text is only a fallback.
func remotingFailure(ctx context.Context, message, id string) error {
	if ctx.Err() != nil {
		return ctx.Err()
	}
	text := strings.ToLower(id + " " + message)
	has := func(words ...string) bool {
		for _, w := range words {
			if strings.Contains(text, w) {
				return true
			}
		}
		return false
	}
	code := "unreachable"
	switch {
	case has("trustedhosts"):
		code = "winrm_untrusted_host"
	case has("accessdenied", "access is denied", "user name or password is incorrect", "logon failure", "unable to authenticate"):
		code = "credential_check_failed"
	case has("certificate", "ca is not trusted", "cn does not match", "revocation"):
		code = "trust_failed"
	case has("cannot be resolved", "no such host", "could not be resolved"):
		code = "dns_failed"
	}
	return &hostmonitor.CollectionError{Code: code, Cause: errors.New(code)}
}

const psRemotingLoader = `$ErrorActionPreference='Stop'; $ProgressPreference='SilentlyContinue'
try { [Console]::InputEncoding=New-Object Text.UTF8Encoding($false) } catch {}
try { [Console]::OutputEncoding=New-Object Text.UTF8Encoding($false) } catch {}
try {
 $r=[Console]::In.ReadToEnd() | ConvertFrom-Json
 $opt=@{IdleTimeout=60000; OpenTimeout=20000}
 if ($r.use_ssl -and $r.skip_verify) { $opt.SkipCACheck=$true; $opt.SkipCNCheck=$true; $opt.SkipRevocationCheck=$true }
 $so=New-PSSessionOption @opt
 $cred=New-Object Management.Automation.PSCredential($r.username,(ConvertTo-SecureString $r.password -AsPlainText -Force))
 $inputText=[Text.Encoding]::UTF8.GetString([Convert]::FromBase64String($r.input))
 $sb={
  param($script,$inputText)
  $sw=New-Object IO.StringWriter
  [Console]::SetOut($sw)
  [Console]::SetIn((New-Object IO.StringReader($inputText)))
  & ([ScriptBlock]::Create($script))
  [Console]::Out.Flush()
  $sw.ToString()
 }
 $icm=@{ComputerName=$r.address; Port=$r.port; Credential=$cred; Authentication='Negotiate'; SessionOption=$so; ScriptBlock=$sb; ArgumentList=@($r.script,$inputText)}
 if ($r.use_ssl) { $icm.UseSSL=$true }
 $out=Invoke-Command @icm
 [Console]::Out.Write((@($out) -join ''))
} catch {
 $o=@{error=[string]$_.Exception.Message}
 if ($_.Exception -is [Management.Automation.Remoting.PSRemotingTransportException] -or $_.FullyQualifiedErrorId -match 'PSSessionStateBroken|PSSessionOpenFailed') { $o.remoting_id=[string]$_.FullyQualifiedErrorId }
 [Console]::Out.Write(($o | ConvertTo-Json -Compress)); exit 0
}`

func runWMI(ctx context.Context, target hostmonitor.Target, command Command, max int, c Credential) ([]byte, error) {
	if runtime.GOOS != "windows" || target.OS != "windows" {
		return nil, ErrUnsupported
	}
	if target.Port != 0 {
		return nil, ErrUnsupported
	}
	wrapped, err := wmiCommand(target, command, c)
	if err != nil {
		return nil, err
	}
	wrapped.SeparateStderr = command.SeparateStderr
	return runLocal(ctx, wrapped, max)
}

func wmiCommand(target hostmonitor.Target, command Command, c Credential) (Command, error) {
	if c.Username == "" || c.Password == "" {
		return Command{}, ErrCredentials
	}
	var req struct {
		Group string `json:"group"`
	}
	if json.Unmarshal(command.Stdin, &req) != nil {
		return Command{}, ErrUnsupported
	}
	switch req.Group {
	case "system", "storage", "processes", "services":
	default:
		return Command{}, ErrUnsupported
	}
	script, err := decodePowerShell(command)
	if err != nil {
		return Command{}, err
	}
	input, err := json.Marshal(struct {
		Address  string `json:"address"`
		Username string `json:"username"`
		Password string `json:"password"`
		Script   string `json:"script"`
		Input    []byte `json:"input"`
	}{target.Address, c.Username, c.Password, script, command.Stdin})
	if err != nil {
		return Command{}, ErrCommand
	}
	return Command{Program: "powershell.exe", Args: []string{"-NoLogo", "-NoProfile", "-NonInteractive", "-EncodedCommand", encodePowerShell(wmiLoader)}, Stdin: input}, nil
}

const wmiLoader = `$ErrorActionPreference='Stop'; $ProgressPreference='SilentlyContinue'
$env:PSModulePath=[IO.Path]::Combine($PSHOME,'Modules')
[Console]::InputEncoding=New-Object Text.UTF8Encoding($false)
[Console]::OutputEncoding=New-Object Text.UTF8Encoding($false)
$session=$null
try {
 $r=[Console]::In.ReadToEnd() | ConvertFrom-Json
 $secret=ConvertTo-SecureString $r.password -AsPlainText -Force
 $credential=New-Object Management.Automation.PSCredential($r.username,$secret)
 $session=New-CimSession -ComputerName $r.address -Credential $credential -SessionOption (New-CimSessionOption -Protocol Dcom) -OperationTimeoutSec 15
 function Get-CimInstance {
  [CmdletBinding()] param([Parameter(Position=0)][string]$ClassName,[string]$Filter,[string]$Namespace='root/cimv2')
  CimCmdlets\Get-CimInstance @PSBoundParameters -CimSession $session
 }
 $env:COMPUTERNAME=$r.address
 [Console]::SetIn((New-Object IO.StringReader([Text.Encoding]::UTF8.GetString([Convert]::FromBase64String($r.input)))))
 & ([ScriptBlock]::Create($r.script))
} catch { [Console]::Error.Write('CIM DCOM query failed'); exit 1 }
finally { if($session) { Remove-CimSession $session -ErrorAction SilentlyContinue } }`
