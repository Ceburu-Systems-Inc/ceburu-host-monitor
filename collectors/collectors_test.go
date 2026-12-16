package collectors

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	hostmonitor "github.com/Ceburu-Systems-Inc/ceburu-host-monitor"
	"github.com/Ceburu-Systems-Inc/ceburu-host-monitor/transport"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

type captureExecutor struct {
	command  transport.Command
	body     []byte
	response []byte
}

func (e *captureExecutor) Run(_ context.Context, _ hostmonitor.Target, c transport.Command, _ int) ([]byte, error) {
	e.command = c
	e.body = c.Stdin
	return e.response, nil
}
func TestBuiltinsCoverEveryGroup(t *testing.T) {
	for _, g := range hostmonitor.Groups {
		if g.UsesHostTransport() && Builtins(nil)[g] == nil {
			t.Errorf("missing %s", g)
		}
	}
}

func TestMalformedEnvelopeCannotBecomeEmptyAuthoritativeInventory(t *testing.T) {
	executor := &captureExecutor{response: []byte(`{}`)}
	_, err := Builtins(executor)[hostmonitor.Services].Collect(context.Background(), hostmonitor.Request{Target: hostmonitor.Target{OS: "windows", Transport: "winrm"}, MaxRecords: 10, MaxOutputBytes: 4096})
	if err == nil {
		t.Fatal("missing records array accepted as successful empty inventory")
	}
}
func TestRemoteOptionsAreJSONNotExecutable(t *testing.T) {
	e := &captureExecutor{response: []byte(`{"records":[{"id":"42:123","attributes":{"pid":42}}]}`)}
	req := hostmonitor.Request{Target: hostmonitor.Target{OS: "linux", Transport: "ssh", Options: hostmonitor.TargetOptions{Files: []string{"/tmp/a'; $(touch /tmp/no)"}}}, Group: hostmonitor.Files, MaxRecords: 3, MaxOutputBytes: 4096}
	got, err := Builtins(e)[req.Group].Collect(context.Background(), req)
	if err != nil || len(got.Records) != 1 {
		t.Fatalf("%+v %v", got, err)
	}
	var input map[string]any
	if json.Unmarshal(e.body, &input) != nil {
		t.Fatal("options not JSON")
	}
	for _, arg := range e.command.Args {
		if strings.Contains(arg, "touch /tmp/no") {
			t.Fatal("option interpolated into command")
		}
	}
}
func TestScriptErrorsAndUnsupportedVisible(t *testing.T) {
	e := &captureExecutor{response: []byte(`{"error":"access denied"}`)}
	_, err := Builtins(e)[hostmonitor.IIS].Collect(context.Background(), hostmonitor.Request{Target: hostmonitor.Target{OS: "windows", Transport: "winrm"}, Group: hostmonitor.IIS, MaxRecords: 10, MaxOutputBytes: 4096})
	var failure *hostmonitor.CollectionError
	if !errors.As(err, &failure) || failure.Code != "permission_denied" || failure.Message != hostmonitor.FailureMessage("permission_denied") {
		t.Fatalf("%v", err)
	}
	_, err = Builtins(nil)[hostmonitor.Registry].Collect(context.Background(), hostmonitor.Request{Target: hostmonitor.Target{OS: "linux", Transport: "local"}, Group: hostmonitor.Registry})
	if err == nil {
		t.Fatal("unsupported became empty success")
	}
}
func TestFileHashMetadataAndReadLimit(t *testing.T) {
	p := filepath.Join(t.TempDir(), "secret.txt")
	if err := os.WriteFile(p, []byte("private-value"), 0600); err != nil {
		t.Fatal(err)
	}
	req := hostmonitor.Request{Target: hostmonitor.Target{Transport: "local", Options: hostmonitor.TargetOptions{Files: []string{p}}}, Group: hostmonitor.Files, MaxRecords: 10, MaxOutputBytes: 4096}
	first, err := collectFiles(context.Background(), req)
	if err != nil || len(first.Records) != 1 {
		t.Fatalf("%+v %v", first, err)
	}
	b, _ := json.Marshal(first)
	if strings.Contains(string(b), "private-value") {
		t.Fatal("content leaked")
	}
	hash := first.Records[0].Attributes["sha256"]
	os.WriteFile(p, []byte("changed"), 0600)
	second, _ := collectFiles(context.Background(), req)
	if first.Records[0].ID != second.Records[0].ID || hash == second.Records[0].Attributes["sha256"] {
		t.Fatal("identity/hash wrong")
	}
	os.Truncate(p, maxFileRead+1)
	bounded, _ := collectFiles(context.Background(), req)
	if !bounded.Partial {
		t.Fatal("oversize authoritative")
	}
	if bounded.Records[0].Attributes["sha256"] != nil {
		t.Fatal("partial hash emitted")
	}
}
func TestLocalWindowsCommandKeepsScriptOffCommandLine(t *testing.T) {
	command := localWindowsCommand(bytes.Repeat([]byte("x"), 200000), []byte(`{"group":"iis"}`))
	if len(command.Args[len(command.Args)-1]) > 1000 {
		t.Fatal("script must travel on stdin, not argv")
	}
	script, request, found := bytes.Cut(command.Stdin, []byte{0})
	if !found || len(script) != 200000 || string(request) != `{"group":"iis"}` {
		t.Fatal("stdin must be script NUL request")
	}
}

func pythonBinary(t *testing.T) string {
	t.Helper()
	for _, name := range []string{"python3", "python"} {
		if binary, err := exec.LookPath(name); err == nil {
			return binary
		}
	}
	t.Skip("Python fixture runner unavailable")
	return ""
}

func runLinuxScript(t *testing.T, request string) hostmonitor.Result {
	t.Helper()
	source, _ := scripts.ReadFile("scripts/linux/collect.py")
	command := exec.Command(pythonBinary(t), "-I", "-c", string(source))
	command.Stdin = strings.NewReader(request)
	data, err := command.CombinedOutput()
	if err != nil {
		t.Fatalf("%v %s", err, data)
	}
	var result hostmonitor.Result
	if err = json.Unmarshal(data, &result); err != nil || len(result.Records) == 0 {
		t.Fatalf("%v %s", err, data)
	}
	return result
}

func TestLinuxScriptHostIdentityOnThisHost(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("reads this host's /proc")
	}
	host := runLinuxScript(t, `{"group":"system","options":{},"max_records":1,"max_bytes":65536}`).Records[0]
	t.Logf("identity: %v", host.Attributes)
	if release, err := os.ReadFile("/etc/os-release"); err == nil && strings.Contains(string(release), "NAME=") && host.Attributes["os_name"] == "" {
		t.Fatal("os_name missing although /etc/os-release is present")
	}
	if _, ok := host.Attributes["logged_in_users"].([]any); !ok {
		t.Fatalf("logged_in_users must be a list: %v", host.Attributes["logged_in_users"])
	}
}

func TestLinuxScriptServiceDetailOnThisHost(t *testing.T) {
	if _, err := os.Stat("/run/systemd/system"); err != nil {
		t.Skip("systemd is not running")
	}
	result := runLinuxScript(t, `{"group":"services","options":{},"max_records":20,"max_bytes":262144}`)
	for _, r := range result.Records {
		if r.Attributes["account"] != nil && r.Attributes["path"] != nil && r.Attributes["display_name"] != nil {
			t.Logf("service record: %s %v %v", r.ID, r.Attributes, r.Metrics)
			return
		}
	}
	t.Fatalf("no service carried account, path and display_name: %+v", result.Records)
}

func TestLinuxProcessParserUsesPIDAndAbsoluteCreationTime(t *testing.T) {
	binary := pythonBinary(t)
	source, _ := scripts.ReadFile("scripts/linux/collect.py")
	harness := `import io,sys,os,builtins,json
fields=['0']*22
fields[0]='S';fields[1]='2';fields[11]='100';fields[12]='50';fields[17]='3';fields[19]='250';fields[20]='8192';fields[21]='2'
files={'/proc/stat':'cpu 1 2 3 4\nbtime 100\n','/proc/10/stat':'10 (name with ) bracket) '+' '.join(fields),'/proc/10/io':'read_bytes: 12\nwrite_bytes: 14\n','/proc/10/cmdline':'/usr/bin/name\0--flag\0value\0'}
builtins.open=lambda path,*args,**kwargs:io.StringIO(files[path])
class Entry:name='10';path='/proc/10'
os.scandir=lambda path:iter([Entry()])
os.sysconf=lambda name:100 if name=='SC_CLK_TCK' else 4096
exec(sys.argv[1])`
	command := exec.Command(binary, "-c", harness, string(source))
	command.Stdin = strings.NewReader(`{"group":"processes","options":{},"max_records":2,"max_bytes":8192}`)
	data, err := command.CombinedOutput()
	if err != nil {
		t.Fatalf("%v %s", err, data)
	}
	var result hostmonitor.Result
	if err = json.Unmarshal(data, &result); err != nil {
		t.Fatal(err)
	}
	if len(result.Records) != 1 || result.Records[0].ID != "10:102500" || result.Records[0].Attributes["name"] != "name with ) bracket" {
		t.Fatalf("parser identity wrong: %s", data)
	}
	if result.Records[0].Attributes["command_line"] != "/usr/bin/name --flag value" {
		t.Fatalf("command line wrong: %s", data)
	}
	if result.Records[0].Metrics["resident_memory"].Value != 8192 {
		t.Fatalf("metric wrong: %s", data)
	}
}

// The shell fallback must emit the same envelope and record IDs as collect.py; runs only on Linux.
func TestShellFallbackMatchesPythonEnvelope(t *testing.T) {
	if _, err := os.Stat("/proc/stat"); err != nil {
		t.Skip("needs a Linux /proc")
	}
	source, _ := scripts.ReadFile("scripts/linux/collect.sh")
	for _, group := range []string{"system", "storage", "network", "processes"} {
		cmd := exec.Command("sh", "-c", string(source))
		cmd.Stdin = strings.NewReader(`{"group":"` + group + `","options":{},"max_records":2,"max_bytes":65536}`)
		out, err := cmd.Output()
		var envelope struct {
			hostmonitor.Result
			Error string `json:"error"`
		}
		if err != nil || json.Unmarshal(out, &envelope) != nil {
			t.Fatalf("%s: invalid output %q: %v", group, out, err)
		}
		if envelope.Error != "" || len(envelope.Records) == 0 {
			t.Fatalf("%s: %q", group, out)
		}
		if group != "system" && len(envelope.Records) > 2 {
			t.Fatalf("%s: %q", group, out)
		}
		if group == "system" {
			if envelope.Records[0].ID != "host" || envelope.Records[0].Metrics["memory_total"].Unit != "By" {
				t.Fatalf("system record differs from collect.py: %q", out)
			}
			var cores int
			for _, record := range envelope.Records {
				if !strings.HasPrefix(record.ID, "cpu:") {
					continue
				}
				cores++
				metric, ok := record.Metrics["usage_per_core"]
				if !ok || metric.Unit != "%" || metric.Type != "gauge" || metric.Value < 0 || metric.Value > 100.000001 {
					t.Fatalf("per-core metric invalid: %+v in %q", record, out)
				}
				if fmt.Sprint(record.Attributes["cpu"]) != strings.TrimPrefix(record.ID, "cpu:") {
					t.Fatalf("cpu attribute must match record id: %+v", record)
				}
			}
			if cores == 0 {
				t.Fatalf("system shell output missing per-core records: %q", out)
			}
		}
	}
}

// The native groups report the documented metric set on this machine.
func TestBoundedCommandLine(t *testing.T) {
	if got := boundedCommandLine("  a b  "); got != "a b" {
		t.Fatalf("%q", got)
	}
	if got := []rune(boundedCommandLine(strings.Repeat("é", 5000))); len(got) != maxCommandLine {
		t.Fatalf("%d", len(got))
	}
}

func TestNativeHostMetrics(t *testing.T) {
	ctx := context.Background()
	want := map[hostmonitor.Group][]string{
		hostmonitor.System:  {"uptime", "cpu_percent", "memory_used_percent", "swap_total", "process_count", "cpu_logical_processors"},
		hostmonitor.Storage: {"total", "used_percent"},
		hostmonitor.Network: {"received_bytes"},
	}
	for group, names := range want {
		result, err := collectNative(ctx, hostmonitor.Request{Group: group, MaxRecords: 4096, MaxOutputBytes: 2 << 20})
		if err != nil || len(result.Records) == 0 {
			t.Fatalf("%s: %v", group, err)
		}
		for _, name := range names {
			if _, ok := result.Records[0].Metrics[name]; !ok {
				t.Errorf("%s: missing %s in %v", group, name, result.Records[0].Metrics)
			}
		}
		var disk, tcp bool
		for _, r := range result.Records {
			disk = disk || strings.HasPrefix(r.ID, "disk:") && r.Metrics["read_bytes"].Type == "counter"
			tcp = tcp || r.ID == "tcp" && len(r.Metrics) > 0
		}
		if group == hostmonitor.Storage && !disk || group == hostmonitor.Network && !tcp {
			t.Errorf("%s: per-disk I/O or TCP state counts missing", group)
		}
	}
	if runtime.GOOS != "windows" {
		result, _ := collectNative(ctx, hostmonitor.Request{Group: hostmonitor.System})
		if _, ok := result.Records[0].Metrics["load_1"]; !ok {
			t.Error("load average missing")
		}
	}
}

// Per-core CPU records use the C++ attribute key "cpu" and usage_per_core on a 0–100% scale.
func TestNativePerCoreCPUMetrics(t *testing.T) {
	result, err := collectNative(context.Background(), hostmonitor.Request{Group: hostmonitor.System, MaxRecords: 4096, MaxOutputBytes: 2 << 20})
	if err != nil {
		t.Fatal(err)
	}
	host := result.Records[0]
	if host.ID != "host" {
		t.Fatalf("first record must be host, got %s", host.ID)
	}
	if _, ok := host.Metrics["cpu_logical_processors"]; !ok {
		t.Fatalf("host missing cpu_logical_processors: %v", host.Metrics)
	}
	var cores int
	for _, record := range result.Records[1:] {
		if !strings.HasPrefix(record.ID, "cpu:") {
			continue
		}
		cores++
		metric, ok := record.Metrics["usage_per_core"]
		if !ok {
			t.Fatalf("missing usage_per_core on %s", record.ID)
		}
		if metric.Unit != "%" || metric.Type != "gauge" {
			t.Fatalf("%s: want gauge %% got %+v", record.ID, metric)
		}
		if metric.Value < 0 || metric.Value > 100.000001 {
			t.Fatalf("%s: usage_per_core out of range: %v", record.ID, metric.Value)
		}
		want := strings.TrimPrefix(record.ID, "cpu:")
		if fmt.Sprint(record.Attributes["cpu"]) != want {
			t.Fatalf("%s: attribute cpu=%v want %s", record.ID, record.Attributes["cpu"], want)
		}
	}
	if cores == 0 {
		t.Fatal("no per-core cpu records")
	}
	if n, ok := host.Metrics["cpu_logical_processors"]; ok && int(n.Value) != cores {
		t.Fatalf("logical processors %v != per-core records %d", n.Value, cores)
	}
}
