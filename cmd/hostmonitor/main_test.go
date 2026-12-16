package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/Ceburu-Systems-Inc/ceburu-host-monitor/service"
)

func TestFinishRunPreservesFatalErrorsDuringCancellation(t *testing.T) {
	fatal := errors.New("checkpoint or drain failed")
	for _, test := range []struct {
		name string
		run  error
	}{
		{"checkpoint", errors.Join(context.Canceled, fatal)},
		{"wrapped checkpoint", fmt.Errorf("runner: %w", errors.Join(context.Canceled, fatal))},
	} {
		t.Run(test.name, func(t *testing.T) {
			if got := service.FinishRun(test.run); !errors.Is(got, fatal) {
				t.Fatalf("lost fatal shutdown error: %v", got)
			}
		})
	}
}

func TestFinishRunAllowsOrdinaryInterruption(t *testing.T) {
	for _, err := range []error{nil, context.Canceled, errors.Join(context.Canceled), fmt.Errorf("runner: %w", context.Canceled)} {
		if got := service.FinishRun(err); got != nil {
			t.Fatalf("ordinary interruption failed: %v", got)
		}
	}
}

// Every command mode, end to end on this machine.
func TestCommands(t *testing.T) {
	dir := t.TempDir()
	config := filepath.Join(dir, "config.yaml")
	yaml := fmt.Sprintf("collector_id: test\nstate_path: %s\ntargets:\n  - {id: here, os: %s, transport: local, groups: [system, storage, network]}\n  - {id: other, os: %s, transport: local, groups: [processes]}\n",
		filepath.ToSlash(filepath.Join(dir, "state.json")), runtime.GOOS, runtime.GOOS)
	if err := os.WriteFile(config, []byte(yaml), 0600); err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	if err := run([]string{"-config", "../../config.example.yaml", "-check"}, &out); err != nil || !strings.Contains(out.String(), "config ok: 9 targets") {
		t.Fatalf("-check on the example: %v\n%s", err, out.String())
	}

	file := filepath.Join(dir, "out.jsonl")
	if err := run([]string{"-config", config, "-once", "-output", file, "-target", "here", "-group", "system,storage"}, &out); err != nil {
		t.Fatal("-once to a file:", err)
	}
	if got := batchGroups(t, file); !slices.Equal(got, []string{"storage", "system"}) {
		t.Fatalf("filters ignored: %v", got)
	}

	var mu sync.Mutex
	var received []string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		mu.Lock()
		received = append(received, string(body))
		mu.Unlock()
	}))
	defer server.Close()
	config2 := filepath.Join(dir, "http.yaml")
	os.WriteFile(config2, []byte(yaml+"output: {allow_http: true, gzip: false}\n"), 0600)
	if err := run([]string{"-config", config2, "-once", "-http", server.URL, "-spool", filepath.Join(dir, "spool")}, &out); err != nil {
		t.Fatal("-once over HTTP:", err)
	}
	mu.Lock()
	if all := strings.Join(received, "\n"); !strings.Contains(all, `"group":"processes"`) || !strings.Contains(all, `"group":"network"`) {
		t.Fatalf("-once exited before the queue was sent: %d requests", len(received))
	}
	mu.Unlock()

	for _, args := range [][]string{
		{"-config", config, "-check", "-target", "missing"},
		{"-config", config, "-check", "-group", "made_up"},
		{"-config", filepath.Join(dir, "absent.yaml"), "-check"},
		{"-check"},
	} {
		if err := run(args, &out); err == nil {
			t.Errorf("%v accepted", args)
		}
	}
}

func batchGroups(t *testing.T, path string) []string {
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var groups []string
	for _, line := range strings.Split(strings.TrimSpace(string(data)), "\n") {
		var b struct {
			Group  string
			Health struct{ Status string }
		}
		if err := json.Unmarshal([]byte(line), &b); err != nil || b.Health.Status == "failed" {
			t.Fatalf("bad batch %q: %v", line, err)
		}
		groups = append(groups, b.Group)
	}
	slices.Sort(groups)
	return groups
}
