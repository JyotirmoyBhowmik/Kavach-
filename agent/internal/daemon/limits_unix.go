//go:build !windows

package daemon

import (
	"os"
	"runtime"
	"strconv"
	"strings"
	"time"
)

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

func readSelfCPUTime() (time.Duration, bool) {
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
	if len(fields) < 13 {
		return 0, false
	}
	utime, uerr := strconv.ParseUint(fields[11], 10, 64)
	stime, serr := strconv.ParseUint(fields[12], 10, 64)
	if uerr != nil || serr != nil {
		return 0, false
	}
	// Linux USER_HZ is 100 ticks/sec on amd64/arm64.
	return time.Duration(utime+stime) * 10 * time.Millisecond, true
}
