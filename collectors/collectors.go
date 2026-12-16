// Package collectors implements read-only inventory and measured host telemetry.
package collectors

import (
	"cmp"
	"context"
	"embed"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"runtime"
	"strings"
	"unicode/utf16"

	hostmonitor "github.com/Ceburu-Systems-Inc/ceburu-host-monitor"
	"github.com/Ceburu-Systems-Inc/ceburu-host-monitor/transport"
)

// Scripts run on the monitored machine: PowerShell over WinRM/WMI or locally, Python 3 over SSH or locally.
//
//go:embed scripts
var scripts embed.FS

// Builtins returns one collector per host group; nothing runs until a poll. Each poll goes to the
// native Go collector when the target is this machine and one exists, otherwise to the group's
// script, run locally or through the target's transport.
func Builtins(executor transport.Executor) map[hostmonitor.Group]hostmonitor.Collector {
	out := map[hostmonitor.Group]hostmonitor.Collector{}
	for _, group := range hostmonitor.Groups {
		if group.UsesHostTransport() {
			out[group] = hostmonitor.CollectorFunc(func(ctx context.Context, req hostmonitor.Request) (hostmonitor.Result, error) {
				req.Group = group
				return collect(ctx, executor, req)
			})
		}
	}
	return out
}

func collect(ctx context.Context, executor transport.Executor, req hostmonitor.Request) (hostmonitor.Result, error) {
	if req.Group == hostmonitor.Hypervisor {
		return hostmonitor.Result{}, errors.New("hypervisor collection requires the hypervisor package") // monitor.Collectors wires it
	}
	if err := ctx.Err(); err != nil {
		return hostmonitor.Result{}, err
	}
	req.MaxRecords = cmp.Or(max(req.MaxRecords, 0), 1000)
	req.MaxOutputBytes = cmp.Or(max(req.MaxOutputBytes, 0), 1<<20)
	osName := strings.ToLower(req.Target.OS)
	if local := req.Target.Transport == "" || req.Target.Transport == "local"; local {
		osName = runtime.GOOS
		if native := nativeCollector(req, osName); native != nil {
			result, err := native(ctx, req)
			if err != nil {
				return result, err
			}
			return boundResult(req, result)
		}
	}
	switch {
	case osName != "windows" && osName != "linux":
		return hostmonitor.Result{}, fmt.Errorf("%s is unsupported on %s", req.Group, osName)
	case osName == "linux" && (req.Group == hostmonitor.Registry || req.Group == hostmonitor.IIS):
		return hostmonitor.Result{}, fmt.Errorf("%s is unsupported on linux", req.Group)
	case executor == nil:
		return hostmonitor.Result{}, errors.New("script collection requires an executor")
	}
	return collectScript(ctx, executor, req, osName)
}

// nativeCollector picks the in-process collector for a local poll, or nil to run the script.
func nativeCollector(req hostmonitor.Request, osName string) func(context.Context, hostmonitor.Request) (hostmonitor.Result, error) {
	switch req.Group {
	case hostmonitor.System, hostmonitor.Storage, hostmonitor.Network:
		if osName != "windows" { // the Windows scripts report more than the native collector
			return collectNative
		}
	case hostmonitor.Processes:
		return collectNative
	case hostmonitor.Files:
		return collectFiles
	}
	return nil
}

func collectScript(ctx context.Context, executor transport.Executor, req hostmonitor.Request, osName string) (hostmonitor.Result, error) {
	source, err := scriptSource(osName, req.Group)
	if err != nil {
		return hostmonitor.Result{}, err
	}
	shellSource, err := scripts.ReadFile("scripts/linux/collect.sh")
	if err != nil {
		return hostmonitor.Result{}, err
	}
	input, err := json.Marshal(struct {
		Group      hostmonitor.Group         `json:"group"`
		Options    hostmonitor.TargetOptions `json:"options"`
		Cursor     json.RawMessage           `json:"cursor,omitempty"`
		MaxRecords int                       `json:"max_records"`
		MaxBytes   int                       `json:"max_bytes"`
	}{req.Group, req.Target.Options, req.Cursor, req.MaxRecords, req.MaxOutputBytes})
	if err != nil {
		return hostmonitor.Result{}, err
	}
	command := transport.Command{Program: "sh", Args: []string{"-c", linuxLauncher, "sh", string(source), string(shellSource)}, Stdin: input}
	if osName == "windows" {
		units := utf16.Encode([]rune(string(source)))
		data := make([]byte, len(units)*2)
		for i, u := range units {
			binary.LittleEndian.PutUint16(data[i*2:], u)
		}
		command = transport.Command{Program: "powershell.exe", Args: []string{"-NoLogo", "-NoProfile", "-NonInteractive", "-EncodedCommand", base64.StdEncoding.EncodeToString(data)}, Stdin: input}
		if req.Target.Transport == "" || req.Target.Transport == "local" {
			command = localWindowsCommand(source, input)
		}
	}
	command.SeparateStderr = true
	data, err := executor.Run(ctx, req.Target, command, req.MaxOutputBytes)
	if err != nil {
		return hostmonitor.Result{}, err
	}
	if len(data) > req.MaxOutputBytes {
		return hostmonitor.Result{}, errors.New("collector exceeded output limit")
	}
	var envelope struct {
		hostmonitor.Result
		Error string `json:"error"`
	}
	if err := json.Unmarshal(data, &envelope); err != nil {
		return hostmonitor.Result{}, fmt.Errorf("decode %s collector: %w", req.Group, err)
	}
	if envelope.Error != "" {
		return hostmonitor.Result{}, hostmonitor.ClassifyCollectionError(errors.New(envelope.Error))
	}
	if envelope.Records == nil {
		return hostmonitor.Result{}, errors.New("collector response must contain a records array")
	}
	if len(envelope.Records) > req.MaxRecords {
		return hostmonitor.Result{}, errors.New("collector exceeded record limit; cursor not accepted")
	}
	for _, r := range envelope.Records {
		if r.ID == "" {
			return hostmonitor.Result{}, errors.New("collector returned empty record identity")
		}
	}
	return envelope.Result, nil
}

// linuxLauncher runs collect.py ($1) with the first Python 3 it finds (RHEL 8+ minimal ships only
// platform-python), else the POSIX sh collector ($2) for Alpine, BusyBox and container images.
// Plain "python" is skipped because it can still be Python 2.
const linuxLauncher = `for py in python3 /usr/libexec/platform-python; do
  command -v "$py" >/dev/null 2>&1 && exec "$py" -c "$1"
done
exec sh -c "$2"`

func scriptSource(osName string, group hostmonitor.Group) ([]byte, error) {
	if osName != "windows" {
		return scripts.ReadFile("scripts/linux/collect.py")
	}
	name := string(group)
	method := ""
	switch group {
	case hostmonitor.System:
		method = "System"
	case hostmonitor.Storage:
		method = "Storage"
	case hostmonitor.Network:
		method = "Network"
	case hostmonitor.Processes:
		method = "Processes"
	case hostmonitor.Services:
		method = "Services"
	case hostmonitor.Files:
		method = "Files"
	case hostmonitor.Registry:
		method = "Registry"
	case hostmonitor.IIS:
		method = "IIS"
	default:
		return nil, fmt.Errorf("unsupported windows group: %s", group)
	}
	common, err := scripts.ReadFile("scripts/windows/common.ps1")
	if err != nil {
		return nil, err
	}
	producer, err := scripts.ReadFile("scripts/windows/" + name + ".ps1")
	if err != nil {
		return nil, err
	}
	footer, err := scripts.ReadFile("scripts/windows/result.ps1")
	if err != nil {
		return nil, err
	}
	return []byte(string(common) + "\n" + string(producer) + "\ntry { Collect-" + method + " } catch { $script:result = @{error = $_.Exception.Message} }\n" + string(footer)), nil
}

// localWindowsCommand sends the script on stdin, ahead of the request and separated by a NUL, because
// the larger scripts exceed the command-line limit. Remote transports already ship it out of band.
func localWindowsCommand(source, input []byte) transport.Command {
	const bootstrap = `[Console]::InputEncoding=[Text.UTF8Encoding]::new($false);$all=[Console]::In.ReadToEnd();$cut=$all.IndexOf([char]0);$localInput=$all.Substring($cut+1);& ([scriptblock]::Create($all.Substring(0,$cut)))`
	units := utf16.Encode([]rune(bootstrap))
	data := make([]byte, len(units)*2)
	for i, u := range units {
		binary.LittleEndian.PutUint16(data[i*2:], u)
	}
	stdin := append(append(append([]byte{}, source...), 0), input...)
	return transport.Command{Program: "powershell.exe", Args: []string{"-NoLogo", "-NoProfile", "-NonInteractive", "-EncodedCommand", base64.StdEncoding.EncodeToString(data)}, Stdin: stdin}
}

type processInfo struct {
	parent  int32
	threads uint32
}

// boundResult cuts records past the record or byte budget and marks the result partial, so an
// oversized host never fails a poll outright.
func boundResult(req hostmonitor.Request, result hostmonitor.Result) (hostmonitor.Result, error) {
	used := 64 + len(result.Cursor)
	for i, record := range result.Records {
		data, err := json.Marshal(record)
		if err != nil {
			return hostmonitor.Result{}, err
		}
		used += len(data) + 1
		if i >= req.MaxRecords || used > req.MaxOutputBytes {
			result.Records, result.Partial = result.Records[:i], true
			break
		}
	}
	return result, nil
}
