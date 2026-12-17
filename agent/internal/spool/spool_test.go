package spool

import (
	"strings"
	"testing"
	"time"
)

func TestSpoolEvictsDeltasBeforeNewestSnapshot(t *testing.T) {
	dir := t.TempDir()
	sp, err := Open(dir, 900, 24*time.Hour)
	if err != nil {
		t.Fatal(err)
	}

	snapPayload := []byte(`{"snapshot":"keep-newest","pad":"` + strings.Repeat("a", 200) + `"}`)
	deltaPayload := []byte(`{"delta":"evict-me","pad":"` + strings.Repeat("b", 350) + `"}`)

	if err := sp.Enqueue(KindSnapshot, 1, "k:snap:1", snapPayload); err != nil {
		t.Fatal(err)
	}
	if err := sp.Enqueue(KindDelta, 2, "k:delta:2", deltaPayload); err != nil {
		t.Fatal(err)
	}
	if err := sp.Enqueue(KindDelta, 3, "k:delta:3", deltaPayload); err != nil {
		t.Fatal(err)
	}

	entries, err := sp.PeekAll()
	if err != nil {
		t.Fatal(err)
	}
	hasSnap := false
	for _, e := range entries {
		if e.Kind == KindSnapshot && e.Sequence == 1 {
			hasSnap = true
		}
	}
	if !hasSnap {
		t.Fatalf("expected newest snapshot to be preserved, got entries=%+v", entries)
	}
	st := sp.Stats()
	if st.DroppedCount == 0 || !sp.ConsumeNeedsFullSnapshot() {
		t.Fatalf("expected delta eviction to increment DroppedCount and set NeedsFullSnapshot, got %+v", st)
	}
}
