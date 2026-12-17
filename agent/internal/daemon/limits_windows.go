//go:build windows

package daemon

import (
	"runtime"
	"syscall"
	"time"
	"unsafe"
)

var (
	modKernel32Limits     = syscall.NewLazyDLL("kernel32.dll")
	modPsapiLimits        = syscall.NewLazyDLL("psapi.dll")
	procGetCurrentProcess = modKernel32Limits.NewProc("GetCurrentProcess")
	procGetProcessTimes   = modKernel32Limits.NewProc("GetProcessTimes")
	procGetProcessMemInfo = modPsapiLimits.NewProc("GetProcessMemoryInfo")
	procSetPriorityClass  = modKernel32Limits.NewProc("SetPriorityClass")
)

const belowNormalPriorityClass = 0x00004000

type processMemoryCounters struct {
	CB                         uint32
	PageFaultCount             uint32
	PeakWorkingSetSize         uintptr
	WorkingSetSize             uintptr
	QuotaPeakPagedPoolUsage    uintptr
	QuotaPagedPoolUsage        uintptr
	QuotaPeakNonPagedPoolUsage uintptr
	QuotaNonPagedPoolUsage     uintptr
	PagefileUsage              uintptr
	PeakPagefileUsage          uintptr
}

func init() {
	// Keep background endpoint agent below interactive desktop/server workloads on Windows.
	h, _, _ := procGetCurrentProcess.Call()
	if h != 0 {
		_, _, _ = procSetPriorityClass.Call(h, uintptr(belowNormalPriorityClass))
	}
}

// ReadMemoryRSSBytes returns current Windows WorkingSetSize via psapi GetProcessMemoryInfo.
func ReadMemoryRSSBytes() int64 {
	h, _, _ := procGetCurrentProcess.Call()
	if h != 0 {
		var pmc processMemoryCounters
		pmc.CB = uint32(unsafe.Sizeof(pmc))
		r1, _, _ := procGetProcessMemInfo.Call(h, uintptr(unsafe.Pointer(&pmc)), uintptr(pmc.CB))
		if r1 != 0 && pmc.WorkingSetSize > 0 {
			return int64(pmc.WorkingSetSize)
		}
	}
	var ms runtime.MemStats
	runtime.ReadMemStats(&ms)
	return int64(ms.Sys)
}

func readSelfCPUTime() (time.Duration, bool) {
	h, _, _ := procGetCurrentProcess.Call()
	if h == 0 {
		return 0, false
	}
	var creation, exit, kernel, user syscall.Filetime
	r1, _, _ := procGetProcessTimes.Call(
		h,
		uintptr(unsafe.Pointer(&creation)),
		uintptr(unsafe.Pointer(&exit)),
		uintptr(unsafe.Pointer(&kernel)),
		uintptr(unsafe.Pointer(&user)),
	)
	if r1 == 0 {
		return 0, false
	}
	// Filetime is in 100-nanosecond intervals.
	k := time.Duration(kernel.Nanoseconds())
	u := time.Duration(user.Nanoseconds())
	return k + u, true
}
