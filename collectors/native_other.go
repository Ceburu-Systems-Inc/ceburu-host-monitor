//go:build !windows

package collectors

import (
	"context"
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

// processSnapshot is Windows-only; elsewhere gopsutil reads parents and threads cheaply per process.
func processSnapshot() map[int32]processInfo { return nil }

func hungProcesses() map[int32]bool { return nil }

// addSystemCPUDetails fills Linux handle and thread totals used by the C++ cpuDetails block.
// Returns false when an optional reading failed so the poll can be marked partial.
func addSystemCPUDetails(ctx context.Context, m metrics) bool {
	ok := true
	if raw, err := os.ReadFile("/proc/sys/fs/file-nr"); err == nil {
		fields := strings.Fields(string(raw))
		if len(fields) > 0 {
			if n, err := strconv.ParseFloat(fields[0], 64); err == nil {
				m.gauge("cpu_handle_count", n, "1")
			} else {
				ok = false
			}
		}
	} else {
		ok = false
	}
	if ctx.Err() != nil {
		return false
	}
	threads := 0
	entries, err := os.ReadDir("/proc")
	if err != nil {
		return false
	}
	for _, entry := range entries {
		if !entry.IsDir() {
			continue
		}
		name := entry.Name()
		if _, err := strconv.Atoi(name); err != nil {
			continue
		}
		tasks, err := os.ReadDir(filepath.Join("/proc", name, "task"))
		if err != nil {
			continue
		}
		threads += len(tasks)
		if ctx.Err() != nil {
			return false
		}
	}
	if threads > 0 {
		m.gauge("cpu_thread_count", float64(threads), "1")
	}
	return ok
}
