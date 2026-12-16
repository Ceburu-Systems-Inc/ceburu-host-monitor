package transport

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"strings"
	"testing"
	"time"

	hostmonitor "github.com/Ceburu-Systems-Inc/ceburu-host-monitor"
)

func TestHelperProcess(t *testing.T) {
	if os.Getenv("CEBURU_TRANSPORT_HELPER") != "1" {
		return
	}
	args := os.Args
	for i, arg := range args {
		if arg == "--" {
			args = args[i+1:]
			break
		}
	}
	switch args[0] {
	case "echo":
		os.Stdout.WriteString(args[1])
	case "both":
		os.Stdout.WriteString("abcd")
		os.Stderr.WriteString("efgh")
	case "sleep":
		time.Sleep(time.Minute)
	case "fail":
		os.Stderr.WriteString("PASSWORD-SECRET")
		os.Exit(3)
	}
	os.Exit(0)
}

func helper(t *testing.T, args ...string) Command {
	t.Helper()
	t.Setenv("CEBURU_TRANSPORT_HELPER", "1")
	return Command{Program: os.Args[0], Args: append([]string{"-test.run=TestHelperProcess", "--"}, args...)}
}

func TestLocalPreservesArgumentsWithoutShell(t *testing.T) {
	want := "a 'quoted' argument ; $(echo should-not-run) & |"
	out, err := New(nil).Run(context.Background(), hostmonitor.Target{Transport: "local"}, helper(t, "echo", want), 1024)
	if err != nil || string(out) != want {
		t.Fatalf("output %q, error %v", out, err)
	}
}

func TestLocalBoundsCombinedOutput(t *testing.T) {
	out, err := New(nil).Run(context.Background(), hostmonitor.Target{Transport: "local"}, helper(t, "both"), 5)
	if !errors.Is(err, ErrOutputLimit) || len(out) != 5 {
		t.Fatalf("output %q, error %v", out, err)
	}
}

func TestLocalCancellation(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()
	start := time.Now()
	_, err := New(nil).Run(ctx, hostmonitor.Target{Transport: "local"}, helper(t, "sleep"), 1024)
	if !errors.Is(err, context.DeadlineExceeded) || time.Since(start) > 5*time.Second {
		t.Fatalf("cancel: %v after %s", err, time.Since(start))
	}
}

func TestCommandErrorDoesNotExposeOutput(t *testing.T) {
	_, err := New(nil).Run(context.Background(), hostmonitor.Target{Transport: "local"}, helper(t, "fail"), 1024)
	if !errors.Is(err, ErrCommand) || strings.Contains(err.Error(), "SECRET") {
		t.Fatalf("error %v", err)
	}
}

func TestRejectUnknownAndMissingCredentials(t *testing.T) {
	for _, transport := range []string{"unknown", "ssh", "winrm"} {
		_, err := New(nil).Run(context.Background(), hostmonitor.Target{Transport: transport, Address: "127.0.0.1"}, Command{Program: "echo"}, 1024)
		want := ErrCredentials
		if transport == "unknown" {
			want = ErrUnsupported
		}
		if !errors.Is(err, want) {
			t.Fatalf("%s error %v, want %v", transport, err, want)
		}
	}
}

func TestEnvironmentCredentialsValidateReference(t *testing.T) {
	t.Setenv("TESTHOST_USERNAME", "testuser")
	t.Setenv("TESTHOST_PASSWORD", "secret")
	c, err := (EnvCredentials{}).Resolve(context.Background(), "TESTHOST")
	if err != nil || c.Username != "testuser" || c.Password != "secret" {
		t.Fatalf("resolve: %v", err)
	}
	for _, ref := range []string{"", "test-host", "SECRET\nOTHER", "1BAD"} {
		if _, err := (EnvCredentials{}).Resolve(context.Background(), ref); err == nil {
			t.Fatalf("accepted invalid ref %q", ref)
		}
	}
}

func TestCredentialFormattingAndJSONAreRedacted(t *testing.T) {
	c := Credential{Username: "secret-user", Password: "secret-password", PrivateKey: "secret-key"}
	data, err := json.Marshal(c)
	if err != nil {
		t.Fatal(err)
	}
	for _, s := range []string{string(data), fmt.Sprint(c), fmt.Sprintf("%#v", c)} {
		if strings.Contains(s, "secret") {
			t.Fatal("credential exposed")
		}
	}
}

func TestSSHQuotesEachArgument(t *testing.T) {
	got, err := sshCommand(Command{Program: "python3", Args: []string{"-c", "print('hello'); $(touch /tmp/no)", "a b"}})
	want := `'python3' '-c' 'print('"'"'hello'"'"'); $(touch /tmp/no)' 'a b'`
	if err != nil || got != want {
		t.Fatalf("command %q error %v", got, err)
	}
	if _, err := sshCommand(Command{Program: "echo", Args: []string{"bad\x00value"}}); err == nil {
		t.Fatal("accepted NUL")
	}
}

func TestStructuredStdoutIsNotCorruptedByDiagnostics(t *testing.T) {
	command := helper(t, "both")
	command.SeparateStderr = true
	out, err := New(nil).Run(context.Background(), hostmonitor.Target{Transport: "local"}, command, 1024)
	if err != nil || string(out) != "abcd" {
		t.Fatalf("stdout %q error %v", out, err)
	}
}
