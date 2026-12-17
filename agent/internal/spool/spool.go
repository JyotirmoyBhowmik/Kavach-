package spool

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"sync"
	"time"

	"github.com/jyotirmoyb/kavach/agent/internal/config"
	agentcrypto "github.com/jyotirmoyb/kavach/agent/internal/crypto"
)

type EntryKind string

const (
	KindSnapshot EntryKind = "snapshot"
	KindDelta    EntryKind = "delta"
)

// Entry represents a queued inventory payload committed atomically to disk.
type Entry struct {
	ID             string          `json:"id"`
	Kind           EntryKind       `json:"kind"`
	Sequence       int             `json:"sequence"`
	IdempotencyKey string          `json:"idempotency_key"`
	CreatedAt      time.Time       `json:"created_at"`
	Payload        json.RawMessage `json:"payload"`
}

// Stats summarizes queue depth, disk bytes, and dropped counters.
type Stats struct {
	Depth             int
	BytesUsed         int64
	DroppedCount      int
	NeedsFullSnapshot bool
}

// Spool is a bounded, fsynced FIFO disk queue with delta-first eviction.
type Spool struct {
	mu                sync.Mutex
	dir               string
	maxBytes          int64
	maxAge            time.Duration
	droppedCount      int
	needsFullSnapshot bool
}

// Open initializes a strict-0700 transactional spool directory.
func Open(dir string, maxBytes int64, maxAge time.Duration) (*Spool, error) {
	if maxBytes <= 0 {
		maxBytes = 100 * 1024 * 1024
	}
	if maxAge <= 0 {
		maxAge = 7 * 24 * time.Hour
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, fmt.Errorf("create spool dir: %w", err)
	}
	_ = config.EnsureRestrictedACL(dir, true)
	s := &Spool{dir: dir, maxBytes: maxBytes, maxAge: maxAge}
	if err := s.enforceLocked(time.Now().UTC()); err != nil {
		return nil, err
	}
	return s, nil
}

// Enqueue writes an entry atomically (temp + fsync + rename) and enforces capacity/age limits.
func (s *Spool) Enqueue(kind EntryKind, seq int, idempotencyKey string, payload []byte) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	now := time.Now().UTC()
	entry := Entry{
		ID:             fmt.Sprintf("%010d-%d-%s", seq, now.UnixNano(), kind),
		Kind:           kind,
		Sequence:       seq,
		IdempotencyKey: idempotencyKey,
		CreatedAt:      now,
		Payload:        json.RawMessage(payload),
	}
	raw, err := json.Marshal(entry)
	if err != nil {
		return err
	}
	path := filepath.Join(s.dir, entry.ID+".json")
	if err := agentcrypto.WriteFileAtomic0600(path, raw); err != nil {
		return fmt.Errorf("write spool entry: %w", err)
	}
	return s.enforceLocked(now)
}

// PeekAll returns queued entries in FIFO order.
func (s *Spool) PeekAll() ([]Entry, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	entries, _, err := s.loadAllLocked()
	return entries, err
}

// Remove deletes an acknowledged entry from disk.
func (s *Spool) Remove(id string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	path := filepath.Join(s.dir, filepath.Base(id)+".json")
	err := os.Remove(path)
	if os.IsNotExist(err) {
		return nil
	}
	return err
}

// DropAllDeltas removes queued delta entries (e.g. after 409 AGENT_DELTA_BASE_MISMATCH).
func (s *Spool) DropAllDeltas() (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	entries, files, err := s.loadAllLocked()
	if err != nil {
		return 0, err
	}
	dropped := 0
	for _, e := range entries {
		if e.Kind == KindDelta {
			if p, ok := files[e.ID]; ok {
				if err := os.Remove(p); err == nil {
					dropped++
					s.droppedCount++
				}
			}
		}
	}
	if dropped > 0 {
		s.needsFullSnapshot = true
	}
	return dropped, nil
}

// ConsumeNeedsFullSnapshot checks and resets the resync flag.
func (s *Spool) ConsumeNeedsFullSnapshot() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	val := s.needsFullSnapshot
	s.needsFullSnapshot = false
	return val
}

// Stats returns current queue depth and disk usage.
func (s *Spool) Stats() Stats {
	s.mu.Lock()
	defer s.mu.Unlock()
	entries, files, err := s.loadAllLocked()
	if err != nil {
		return Stats{DroppedCount: s.droppedCount, NeedsFullSnapshot: s.needsFullSnapshot}
	}
	var total int64
	for _, e := range entries {
		if info, statErr := os.Stat(files[e.ID]); statErr == nil {
			total += info.Size()
		}
	}
	return Stats{
		Depth:             len(entries),
		BytesUsed:         total,
		DroppedCount:      s.droppedCount,
		NeedsFullSnapshot: s.needsFullSnapshot,
	}
}

func (s *Spool) loadAllLocked() ([]Entry, map[string]string, error) {
	dirEntries, err := os.ReadDir(s.dir)
	if err != nil {
		return nil, nil, err
	}
	var entries []Entry
	files := make(map[string]string)
	for _, de := range dirEntries {
		if de.IsDir() || filepath.Ext(de.Name()) != ".json" {
			continue
		}
		fullPath := filepath.Join(s.dir, de.Name())
		raw, readErr := os.ReadFile(fullPath)
		if readErr != nil {
			continue
		}
		var e Entry
		if unmarshalErr := json.Unmarshal(raw, &e); unmarshalErr != nil {
			// Corrupt entry: quarantine by removing.
			_ = os.Remove(fullPath)
			continue
		}
		entries = append(entries, e)
		files[e.ID] = fullPath
	}
	sort.Slice(entries, func(i, j int) bool {
		if entries[i].Sequence != entries[j].Sequence {
			return entries[i].Sequence < entries[j].Sequence
		}
		return entries[i].CreatedAt.Before(entries[j].CreatedAt)
	})
	return entries, files, nil
}

func (s *Spool) enforceLocked(now time.Time) error {
	entries, files, err := s.loadAllLocked()
	if err != nil {
		return err
	}

	var kept []Entry
	var totalBytes int64
	for _, e := range entries {
		p := files[e.ID]
		if now.Sub(e.CreatedAt) > s.maxAge {
			_ = os.Remove(p)
			s.droppedCount++
			if e.Kind == KindDelta {
				s.needsFullSnapshot = true
			}
			continue
		}
		info, statErr := os.Stat(p)
		if statErr == nil {
			totalBytes += info.Size()
		}
		kept = append(kept, e)
	}

	if totalBytes <= s.maxBytes {
		return nil
	}

	// Pass 1: evict oldest deltas first while preserving newest full snapshot.
	newestSnapIdx := -1
	for i, e := range kept {
		if e.Kind == KindSnapshot {
			newestSnapIdx = i
		}
	}

	var remaining []Entry
	for i, e := range kept {
		if totalBytes > s.maxBytes && e.Kind == KindDelta {
			if info, statErr := os.Stat(files[e.ID]); statErr == nil {
				totalBytes -= info.Size()
			}
			_ = os.Remove(files[e.ID])
			s.droppedCount++
			s.needsFullSnapshot = true
			continue
		}
		_ = i
		remaining = append(remaining, e)
	}

	// Pass 2: if still over cap, evict older snapshots except newestSnapIdx.
	for i, e := range remaining {
		if totalBytes <= s.maxBytes {
			break
		}
		if e.Kind == KindSnapshot && i != newestSnapIdx && len(remaining) > 1 {
			if info, statErr := os.Stat(files[e.ID]); statErr == nil {
				totalBytes -= info.Size()
			}
			_ = os.Remove(files[e.ID])
			s.droppedCount++
		}
	}
	return nil
}
