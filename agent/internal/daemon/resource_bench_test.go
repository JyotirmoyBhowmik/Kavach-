package daemon

import (
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"testing"
	"time"

	"github.com/jyotirmoyb/kavach/agent/internal/collectors"
)

func debian12FixtureEnv(t testing.TB) collectors.Env {
	t.Helper()
	rootDir := filepath.Join("..", "collectors", "testdata", "debian12")
	return collectors.Env{
		Platform:   "linux",
		RootDir:    rootDir,
		LookPath:   func(string) (string, error) { return "", os.ErrNotExist },
		RunReadCmd: func(context.Context, string, ...string) ([]byte, error) { return nil, os.ErrNotExist },
		Hostname:   func() (string, error) { return "bench-debian12", nil },
		GoArch:     "amd64",
		Now:        func() time.Time { return time.Date(2026, 12, 21, 12, 0, 0, 0, time.UTC) },
	}
}

// TestInventoryCycleResourceProfile measures wall duration, memory allocations,
// raw JSON size, and gzip-compressed upload payload bytes for one full inventory cycle.
func TestInventoryCycleResourceProfile(t *testing.T) {
	env := debian12FixtureEnv(t)
	opts := collectors.DefaultOptions(false, false)

	runtime.GC()
	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)

	start := time.Now()
	res, err := collectors.CollectAll(context.Background(), env, opts, 1)
	if err != nil {
		t.Fatalf("CollectAll failed: %v", err)
	}
	rawJSON, err := json.Marshal(res.Snapshot)
	if err != nil {
		t.Fatalf("json.Marshal snapshot: %v", err)
	}
	var gzBuf bytes.Buffer
	gz := gzip.NewWriter(&gzBuf)
	if _, err := gz.Write(rawJSON); err != nil {
		t.Fatalf("gzip write: %v", err)
	}
	if err := gz.Close(); err != nil {
		t.Fatalf("gzip close: %v", err)
	}
	elapsed := time.Since(start)
	runtime.ReadMemStats(&after)

	allocDelta := after.TotalAlloc - before.TotalAlloc
	mallocsDelta := after.Mallocs - before.Mallocs
	t.Logf(
		"inventory_cycle_profile duration=%s packages=%d ports=%d services=%d checks=%d raw_json_bytes=%d gzip_bytes=%d total_alloc_bytes=%d mallocs=%d",
		elapsed,
		len(res.Snapshot.Packages),
		len(res.Snapshot.ListeningPorts),
		len(res.Snapshot.Services),
		len(res.Snapshot.ConfigurationChecks),
		len(rawJSON),
		gzBuf.Len(),
		allocDelta,
		mallocsDelta,
	)

	if allocDelta > 32*1024*1024 {
		t.Fatalf("single inventory cycle exceeded 32 MiB TotalAlloc budget: %d bytes", allocDelta)
	}
	if gzBuf.Len() > 1024*1024 {
		t.Fatalf("single inventory cycle gzip payload exceeded 1 MiB budget: %d bytes", gzBuf.Len())
	}
}

// BenchmarkInventoryCycle supports `go test -bench=BenchmarkInventoryCycle -benchmem ./internal/daemon`.
func BenchmarkInventoryCycle(b *testing.B) {
	env := debian12FixtureEnv(b)
	opts := collectors.DefaultOptions(false, false)
	ctx := context.Background()
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		res, err := collectors.CollectAll(ctx, env, opts, i+1)
		if err != nil {
			b.Fatalf("CollectAll failed: %v", err)
		}
		raw, err := json.Marshal(res.Snapshot)
		if err != nil {
			b.Fatalf("marshal failed: %v", err)
		}
		var gzBuf bytes.Buffer
		gz := gzip.NewWriter(&gzBuf)
		_, _ = gz.Write(raw)
		_ = gz.Close()
	}
}
