package collectors

import (
	"context"
	"unsafe"

	"golang.org/x/sys/windows"
)

var (
	modkernel32                     = windows.NewLazySystemDLL("kernel32.dll")
	procGetProcessHandleCount       = modkernel32.NewProc("GetProcessHandleCount")
	moduser32                       = windows.NewLazySystemDLL("user32.dll")
	procEnumWindows                 = moduser32.NewProc("EnumWindows")
	procGetWindowThreadProcessID    = moduser32.NewProc("GetWindowThreadProcessId")
	procIsHungAppWindow             = moduser32.NewProc("IsHungAppWindow")
	modpdh                          = windows.NewLazySystemDLL("pdh.dll")
	procPdhOpenQueryW               = modpdh.NewProc("PdhOpenQueryW")
	procPdhAddEnglishCounterW       = modpdh.NewProc("PdhAddEnglishCounterW")
	procPdhCollectQueryData         = modpdh.NewProc("PdhCollectQueryData")
	procPdhGetFormattedCounterValue = modpdh.NewProc("PdhGetFormattedCounterValue")
	procPdhCloseQuery               = modpdh.NewProc("PdhCloseQuery")
)

// addSystemCPUDetails fills Windows handle/thread totals and processor queue length from the
// C++ cpuDetails block. Queue length uses the English PDH path so it matches WinRM collection.
func addSystemCPUDetails(ctx context.Context, m metrics) bool {
	ok := true
	snapshot := processSnapshot()
	if len(snapshot) == 0 {
		ok = false
	} else {
		var threads uint32
		var handles uint64
		for pid, info := range snapshot {
			threads += info.threads
			if ctx.Err() != nil {
				return false
			}
			if n, err := processHandleCount(uint32(pid)); err == nil {
				handles += uint64(n)
			}
		}
		if threads > 0 {
			m.gauge("cpu_thread_count", float64(threads), "1")
		}
		if handles > 0 {
			m.gauge("cpu_handle_count", float64(handles), "1")
		}
	}
	if q, err := processorQueueLength(); err == nil {
		m.gauge("cpu_queue_length", q, "{thread}")
	} else {
		ok = false
	}
	return ok
}

func processHandleCount(pid uint32) (uint32, error) {
	handle, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, pid)
	if err != nil {
		return 0, err
	}
	defer windows.CloseHandle(handle)
	var count uint32
	r1, _, errno := procGetProcessHandleCount.Call(uintptr(handle), uintptr(unsafe.Pointer(&count)))
	if r1 == 0 {
		if errno != nil {
			return 0, errno
		}
		return 0, windows.ERROR_INVALID_HANDLE
	}
	return count, nil
}

type pdhFmtCounterValue struct {
	CStatus uint32
	Value   float64
}

func processorQueueLength() (float64, error) {
	var query uintptr
	if r1, _, err := procPdhOpenQueryW.Call(0, 0, uintptr(unsafe.Pointer(&query))); r1 != 0 {
		return 0, err
	}
	defer procPdhCloseQuery.Call(query)
	path, err := windows.UTF16PtrFromString(`\System\Processor Queue Length`)
	if err != nil {
		return 0, err
	}
	var counter uintptr
	if r1, _, err := procPdhAddEnglishCounterW.Call(query, uintptr(unsafe.Pointer(path)), 0, uintptr(unsafe.Pointer(&counter))); r1 != 0 {
		return 0, err
	}
	if r1, _, err := procPdhCollectQueryData.Call(query); r1 != 0 {
		return 0, err
	}
	var value pdhFmtCounterValue
	const pdhFmtDouble = 0x00000200
	if r1, _, err := procPdhGetFormattedCounterValue.Call(counter, pdhFmtDouble, 0, uintptr(unsafe.Pointer(&value))); r1 != 0 {
		return 0, err
	}
	return value.Value, nil
}

// processSnapshot reads every parent PID and thread count in one Toolhelp snapshot; gopsutil takes
// a snapshot per process for these (O(n²): 3.8 s for 466 processes).
func processSnapshot() map[int32]processInfo {
	snapshot, err := windows.CreateToolhelp32Snapshot(windows.TH32CS_SNAPPROCESS, 0)
	if err != nil {
		return nil
	}
	defer windows.CloseHandle(snapshot)
	out := map[int32]processInfo{}
	entry := windows.ProcessEntry32{Size: uint32(unsafe.Sizeof(windows.ProcessEntry32{}))}
	for err = windows.Process32First(snapshot, &entry); err == nil; err = windows.Process32Next(snapshot, &entry) {
		out[int32(entry.ProcessID)] = processInfo{parent: int32(entry.ParentProcessID), threads: entry.Threads}
	}
	return out
}

// hungProcesses returns the processes owning a window that has stopped pumping messages, which is
// what Process.Responding reports. Only windows on the caller's desktop are visible.
func hungProcesses() map[int32]bool {
	hung := map[int32]bool{}
	callback := windows.NewCallback(func(hwnd, _ uintptr) uintptr {
		var pid uint32
		procGetWindowThreadProcessID.Call(hwnd, uintptr(unsafe.Pointer(&pid)))
		if hungWindow, _, _ := procIsHungAppWindow.Call(hwnd); hungWindow != 0 {
			hung[int32(pid)] = true
		}
		return 1
	})
	procEnumWindows.Call(callback)
	return hung
}
