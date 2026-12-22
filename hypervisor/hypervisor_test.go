package hypervisor

import (
	"context"
	"crypto/tls"
	"encoding/pem"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/vmware/govmomi/simulator"
	"github.com/vmware/govmomi/vim25/types"

	hostmonitor "github.com/Ceburu-Systems-Inc/ceburu-host-monitor"
	"github.com/Ceburu-Systems-Inc/ceburu-host-monitor/transport"
)

type fakeExecutor struct {
	calls   []transport.Command
	targets []hostmonitor.Target
	run     func(transport.Command) ([]byte, error)
}

func (f *fakeExecutor) Run(ctx context.Context, target hostmonitor.Target, c transport.Command, _ int) ([]byte, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	f.calls, f.targets = append(f.calls, c), append(f.targets, target)
	return f.run(c)
}
func request(kind string) hostmonitor.Request {
	return hostmonitor.Request{Group: hostmonitor.Hypervisor, Target: hostmonitor.Target{ID: "target", OS: "linux", Transport: "ssh", Options: hostmonitor.TargetOptions{Hypervisor: kind}}, MaxRecords: 100, MaxOutputBytes: 1 << 20}
}

func TestLibvirtMeasuredCountersAndSafeArguments(t *testing.T) {
	const uuid = "11111111-2222-3333-4444-555555555555"
	ex := &fakeExecutor{run: func(c transport.Command) ([]byte, error) {
		if c.Program != "virsh" || len(c.Args) < 4 || c.Args[0] != "-r" || c.Args[1] != "-c" || c.Args[2] != "qemu:///system" {
			t.Fatalf("unsafe args: %+v", c)
		}
		switch c.Args[3] {
		case "nodeinfo":
			return []byte("CPU model: x86_64\nCPU(s): 8\nCPU frequency: 2400 MHz\nMemory size: 8388608 KiB\n"), nil
		case "list":
			return []byte(uuid + "\n"), nil
		case "domstats":
			return []byte("Domain: 'guest'\n  state.state=1\n  cpu.time=123000000\n  balloon.current=2048\n  vcpu.current=2\n  net.0.rx.bytes=3456\n  block.0.rd.bytes=4567\n"), nil
		case "pool-list":
			return []byte(""), nil
		}
		t.Fatalf("unexpected command: %+v", c)
		return nil, nil
	}}
	result, err := Builtin(ex, nil).Collect(context.Background(), request("libvirt"))
	if err != nil {
		t.Fatal(err)
	}
	if len(result.Records) != 2 || result.Partial {
		t.Fatalf("result %+v", result)
	}
	vm := result.Records[1]
	if vm.ID != "libvirt:vm:"+uuid || vm.Metrics["cpu.time"].Type != "counter" || vm.Metrics["cpu.time"].Value != 123000000 || vm.Metrics["memory.assigned"].Value != 2097152 {
		t.Fatalf("measurements %+v", vm)
	}
}

func TestLibvirtRejectsRemoteURIsAndCapsRecords(t *testing.T) {
	ex := &fakeExecutor{run: func(c transport.Command) ([]byte, error) {
		if c.Args[3] == "nodeinfo" {
			return []byte("CPU(s): 4\n"), nil
		}
		return []byte("11111111-2222-3333-4444-555555555555\n"), nil
	}}
	req := request("libvirt")
	req.Target.Options.LibvirtURI = "qemu+ssh://user:secret@host/system"
	if _, err := Builtin(ex, nil).Collect(context.Background(), req); err == nil || len(ex.calls) != 0 {
		t.Fatal("unsafe URI executed")
	}
	req = request("libvirt")
	req.MaxRecords = 1
	out, err := Builtin(ex, nil).Collect(context.Background(), req)
	if err != nil {
		t.Fatal(err)
	}
	if len(out.Records) != 1 || !out.Partial {
		t.Fatalf("cap %+v", out)
	}
}

func TestHyperVUsesEncodedReadOnlyScript(t *testing.T) {
	ex := &fakeExecutor{run: func(c transport.Command) ([]byte, error) {
		if c.Program != "powershell.exe" || !strings.Contains(strings.Join(c.Args, " "), "-EncodedCommand") {
			t.Fatal("PowerShell not encoded")
		}
		return []byte(`{"records":[{"id":"hyperv:vm:stable","attributes":{"kind":"virtual_machine"},"metrics":{"cpu.utilization":{"value":12,"unit":"percent","type":"gauge"}}}]}`), nil
	}}
	req := request("hyperv")
	req.Target.OS = "windows"
	req.Target.Transport = "winrm"
	out, err := Builtin(ex, nil).Collect(context.Background(), req)
	if err != nil {
		t.Fatal(err)
	}
	if out.Records[0].Metrics["cpu.utilization"].Value != 12 {
		t.Fatal(out)
	}
}

func TestUnsupportedCancellationAndBadOutput(t *testing.T) {
	ex := &fakeExecutor{run: func(transport.Command) ([]byte, error) { return []byte(`{"records":[{"id":""}]}`), nil }}
	req := request("unknown")
	if _, err := Builtin(ex, nil).Collect(context.Background(), req); err == nil {
		t.Fatal("unknown hypervisor accepted")
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := Builtin(ex, nil).Collect(ctx, request("libvirt")); !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
	req = request("hyperv")
	req.Target.OS = "windows"
	if _, err := Builtin(ex, nil).Collect(context.Background(), req); err == nil {
		t.Fatal("empty stable ID accepted")
	}
}

type credentialsFunc func(context.Context, string) (transport.Credential, error)

func (f credentialsFunc) Resolve(ctx context.Context, s string) (transport.Credential, error) {
	return f(ctx, s)
}

func TestVSphereSummaryUnitsAndMissingMeasurements(t *testing.T) {
	content := types.ObjectContent{Obj: types.ManagedObjectReference{Type: "HostSystem", Value: "host-1"}, PropSet: []types.DynamicProperty{{Name: "summary", Val: types.HostListSummary{Config: types.HostConfigSummary{Name: "esxi"}, Runtime: &types.HostRuntimeInfo{ConnectionState: types.HostSystemConnectionStateConnected}, Hardware: &types.HostHardwareSummary{MemorySize: 8 << 30, NumCpuCores: 4, CpuMhz: 2400}, QuickStats: types.HostListSummaryQuickStats{OverallCpuUsage: 1200, OverallMemoryUsage: 512, Uptime: 3600}}}}}
	content.PropSet = append(content.PropSet, types.DynamicProperty{Name: "summary.quickStats.overallCpuUsage", Val: int32(1200)}, types.DynamicProperty{Name: "summary.quickStats.overallMemoryUsage", Val: int32(512)})
	row, err := vsphereRecord(content)
	if err != nil {
		t.Fatal(err)
	}
	if row.ID != "vsphere:HostSystem:host-1" || row.Metrics["cpu.used"].Value != 1200e6 || row.Metrics["memory.used"].Value != 512*(1<<20) {
		t.Fatalf("units %+v", row)
	}
	vm := types.ObjectContent{Obj: types.ManagedObjectReference{Type: "VirtualMachine", Value: "vm-1"}, PropSet: []types.DynamicProperty{{Name: "summary", Val: types.VirtualMachineSummary{Runtime: types.VirtualMachineRuntimeInfo{PowerState: types.VirtualMachinePowerStatePoweredOff}}}}}
	row, err = vsphereRecord(vm)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := row.Metrics["cpu.used"]; ok {
		t.Fatal("powered-off VM fabricated runtime measurement")
	}
}

func TestVSphereSimulatorVerifiedTLSAndCap(t *testing.T) {
	model := simulator.VPX()
	if err := model.Create(); err != nil {
		t.Fatal(err)
	}
	defer model.Remove()
	model.Service.TLS = &tls.Config{MinVersion: tls.VersionTLS12}
	server := model.Service.NewServer()
	defer server.Close()
	ca := filepath.Join(t.TempDir(), "ca.pem")
	if err := os.WriteFile(ca, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: server.Certificate().Raw}), 0600); err != nil {
		t.Fatal(err)
	}
	password, _ := server.URL.User.Password()
	creds := credentialsFunc(func(context.Context, string) (transport.Credential, error) {
		return transport.Credential{Username: server.URL.User.Username(), Password: password, TLSCAFile: ca}, nil
	})
	req := request("")
	req.Target.Transport = "vsphere"
	req.Target.OS = "esxi"
	req.Target.Address = server.URL.Host
	req.Target.CredentialRefs = []string{"test"}
	req.MaxRecords = 2
	out, err := Builtin(nil, creds).Collect(context.Background(), req)
	if err != nil {
		t.Fatal(err)
	}
	if len(out.Records) != 2 || !out.Partial {
		t.Fatalf("pagination cap %+v", out)
	}
	req.Target.Address = "http://" + server.URL.Host
	if _, err = Builtin(nil, creds).Collect(context.Background(), req); err == nil {
		t.Fatal("insecure vSphere endpoint accepted")
	}
	req.Target.Address = server.URL.Host
	untrusted := credentialsFunc(func(context.Context, string) (transport.Credential, error) {
		return transport.Credential{Username: "user", Password: "never-log-this"}, nil
	})
	if _, err = Builtin(nil, untrusted).Collect(context.Background(), req); err == nil {
		t.Fatal("untrusted vSphere TLS accepted")
	}
}

func TestVSphereMissingQuickStatsAreOmittedAndExplicitZeroRetained(t *testing.T) {
	c := types.ObjectContent{Obj: types.ManagedObjectReference{Type: "VirtualMachine", Value: "vm"}, PropSet: []types.DynamicProperty{{Name: "summary", Val: types.VirtualMachineSummary{Runtime: types.VirtualMachineRuntimeInfo{PowerState: types.VirtualMachinePowerStatePoweredOn}}}}}
	row, err := vsphereRecord(c)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := row.Metrics["cpu.used"]; ok {
		t.Fatal("missing sample became zero")
	}
	c.PropSet = append(c.PropSet, types.DynamicProperty{Name: "summary.quickStats.overallCpuUsage", Val: int32(0)})
	row, err = vsphereRecord(c)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := row.Metrics["cpu.used"]; !ok {
		t.Fatal("explicit zero lost")
	}
}
