package daemon

import (
	"os"
	"runtime"
	"runtime/debug"
	"strconv"
	"strings"
	"time"
)

// ApplyResourceLimits enforces in-process Go runtime memory and CPU concurrency bounds
// matching docs/agent-protocol.md and systemd cgroup quotas.
func ApplyResourceLimits(maxMemoryMB, maxCPUPercent int) {
	if maxMemoryMB < 32 {
		maxMemoryMB = 32
	}
	if maxMemoryMB > 512 {
		maxMemoryMB = 512
	}
	// Reserve 15% headroom below cgroup MemoryMax for Go binary/stack pages.
	softLimitBytes := (int64(maxMemoryMB) * 1024 * 1024 * 85) / 100
	debug.SetMemoryLimit(softLimitBytes)
	debug.SetGCPercent(50)

	if maxCPUPercent <= 15 {
		runtime.GOMAXPROCS(1)
	} else {
		runtime.GOMAXPROCS(2)
	}
}

// ReadMemoryRSSBytes returns current resident set size from /proc/self/statm (fallback runtime.MemStats).
func ReadMemoryRSSBytes() int64 {
	if raw, err := os.ReadFile("/proc/self/statm"); err == nil {
		fields := strings.Fields(string(raw))
		if len(fields) >= 2 {
			if pages, perr := strconv.ParseInt(fields[1], 10, 64); perr == nil && pages >= 0 {
				return pages * int64(os.Getpagesize())
			}
		}
	}
	var ms runtime.MemStats
	runtime.ReadMemStats(&ms)
	return int64(ms.Sys)
}

// CPUTracker computes average process CPU% between intervals using /proc/self/stat ticks.
type CPUTracker struct {
	lastWall  time.Time
	lastTicks uint64
}

// NewCPUTracker initializes a process CPU sampler.
func NewCPUTracker() *CPUTracker {
	ticks, _ := readSelfCPUTicks()
	return &CPUTracker{lastWall: time.Now(), lastTicks: ticks}
}

// SamplePercent returns average CPU utilization (%) bounded to [0.0, 100.0].
func (c *CPUTracker) SamplePercent() float64 {
	now := time.Now()
	ticks, ok := readSelfCPUTicks()
	elapsed := now.Sub(c.lastWall).Seconds()
	if !ok || elapsed <= 0.1 {
		return 0.0
	}
	deltaTicks := uint64(0)
	if ticks >= c.lastTicks {
		deltaTicks = ticks - c.lastTicks
	}
	c.lastWall = now
	c.lastTicks = ticks
	// Linux USER_HZ is 100 ticks/sec on x86_64/arm64.
	cpuSec := float64(deltaTicks) / 100.0
	pct := (cpuSec / elapsed) * 100.0
	if pct < 0 {
		return 0.0
	}
	if pct > 100.0 {
		return 100.0
	}
	return float64(int(pct*100)) / 100.0
}

func readSelfCPUTicks() (uint64, bool) {
	raw, err := os.ReadFile("/proc/self/stat")
	if err != nil {
		return 0, false
	}
	str := string(raw)
	rparen := strings.LastIndexByte(str, ')')
	if rparen == -1 || rparen+2 >= len(str) {
		return 0, false
	}
	fields := strings.Fields(str[rparen+2:])
	// fields[11]=utime (idx 13 in /proc/pid/stat), fields[12]=stime (idx 14)
	if len(fields) < 13 {
		return 0, false
	}
	utime, uerr := strconv.ParseUint(fields[11], 10, 64)
	stime, serr := strconv.ParseUint(fields[12], 10, 64)
	if uerr != nil || serr != nil {
		return 0, false
	}
	return utime + stime, true
}
