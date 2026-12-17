package daemon

import (
	"runtime"
	"runtime/debug"
	"time"
)

// ApplyResourceLimits enforces in-process Go runtime memory and CPU concurrency bounds
// matching docs/agent-protocol.md, systemd cgroup quotas, and Windows Job/service bounds.
func ApplyResourceLimits(maxMemoryMB, maxCPUPercent int) {
	if maxMemoryMB < 32 {
		maxMemoryMB = 32
	}
	if maxMemoryMB > 512 {
		maxMemoryMB = 512
	}
	// Reserve 15% headroom below ceiling for Go binary/stack pages.
	softLimitBytes := (int64(maxMemoryMB) * 1024 * 1024 * 85) / 100
	debug.SetMemoryLimit(softLimitBytes)
	debug.SetGCPercent(50)

	if maxCPUPercent <= 15 {
		runtime.GOMAXPROCS(1)
	} else {
		runtime.GOMAXPROCS(2)
	}
}

// CPUTracker computes average process CPU% between intervals using OS process timers.
type CPUTracker struct {
	lastWall time.Time
	lastCPU  time.Duration
}

// NewCPUTracker initializes a process CPU sampler.
func NewCPUTracker() *CPUTracker {
	cpuDur, _ := readSelfCPUTime()
	return &CPUTracker{lastWall: time.Now(), lastCPU: cpuDur}
}

// SamplePercent returns average CPU utilization (%) bounded to [0.0, 100.0].
func (c *CPUTracker) SamplePercent() float64 {
	now := time.Now()
	cpuDur, ok := readSelfCPUTime()
	elapsed := now.Sub(c.lastWall).Seconds()
	if !ok || elapsed <= 0.1 {
		return 0.0
	}
	var delta time.Duration
	if cpuDur >= c.lastCPU {
		delta = cpuDur - c.lastCPU
	}
	c.lastWall = now
	c.lastCPU = cpuDur
	pct := (delta.Seconds() / elapsed) * 100.0
	if pct < 0 {
		return 0.0
	}
	if pct > 100.0 {
		return 100.0
	}
	return float64(int(pct*100)) / 100.0
}
