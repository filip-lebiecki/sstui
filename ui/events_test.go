package ui

import (
	"encoding/csv"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"sstui/model"
	"sstui/poller"
)

// TestCollectEventsCachedReuses verifies item 5: between polls the cached
// events slice is reused (same backing array) rather than recomputed, and a
// new snapshot invalidates the cache.
func TestCollectEventsCachedReuses(t *testing.T) {
	evCacheValid = false // isolate from any package-global state

	buf := poller.NewBuffer()
	inode := "777"
	mk := func(sndWnd int) []*model.Connection {
		return []*model.Connection{{
			Protocol: "tcp", State: "ESTAB",
			LocalAddr: "1.1.1.1", LocalPort: "1",
			PeerAddr: "2.2.2.2", PeerPort: "2",
			Inode: &inode, SndWnd: &sndWnd,
		}}
	}

	buf.AddSnapshot(mk(65535)) // no signal yet
	buf.AddSnapshot(mk(0))     // ZERO_WIN onset

	ev1 := collectEventsCached(buf)
	if len(ev1) == 0 {
		t.Fatalf("expected at least one signal onset, got 0")
	}

	ev2 := collectEventsCached(buf)
	if len(ev2) != len(ev1) || &ev1[0] != &ev2[0] {
		t.Errorf("expected cached slice to be reused without recompute")
	}

	// A new snapshot must invalidate the cache.
	buf.AddSnapshot(mk(0))
	ev3 := collectEventsCached(buf)
	if len(ev3) != 0 && &ev3[0] == &ev1[0] {
		t.Errorf("expected cache to be recomputed after a new snapshot")
	}
}

// TestExportEventsWriteErrors: an events export that can't be written (a
// full disk: /dev/full fails every write with ENOSPC) says so. The CSV
// export used to report success: its error was read before the deferred
// Flush that does the writing.
func TestExportEventsWriteErrors(t *testing.T) {
	if _, err := os.Stat("/dev/full"); err != nil {
		t.Skip("no /dev/full")
	}
	if n, err := ExportEventsCSV(nil, "/dev/full"); err == nil {
		t.Errorf("ExportEventsCSV to a full disk = %d, nil; want an error", n)
	}
	if n, err := ExportEventsJSON(nil, "/dev/full"); err == nil {
		t.Errorf("ExportEventsJSON to a full disk = %d, nil; want an error", n)
	}
}

// TestExportEventsCSV: the header, then one row per event.
func TestExportEventsCSV(t *testing.T) {
	path := filepath.Join(t.TempDir(), "events.csv")
	ev := Event{Conn: &model.Connection{Protocol: "tcp", LocalAddr: "1.1.1.1", LocalPort: "1"}}
	n, err := ExportEventsCSV([]Event{ev}, path)
	if err != nil || n != 1 {
		t.Fatalf("ExportEventsCSV = %d, %v; want 1, nil", n, err)
	}
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if rows, err := csv.NewReader(strings.NewReader(string(b))).ReadAll(); err != nil || len(rows) != 2 {
		t.Errorf("exported %q, %v; want the header and one row", rows, err)
	}
}
