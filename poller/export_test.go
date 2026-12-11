package poller

import (
	"encoding/csv"
	"os"
	"path/filepath"
	"testing"

	"sstui/model"
)

func exportBuffer() *Buffer {
	ino := "7"
	b := NewBuffer()
	b.AddSnapshot([]*model.Connection{{Protocol: "tcp", State: "ESTAB", Inode: &ino,
		LocalAddr: "1.1.1.1", LocalPort: "1", PeerAddr: "2.2.2.2", PeerPort: "2"}})
	return b
}

// TestExportCSV: one row per connection after the header.
func TestExportCSV(t *testing.T) {
	path := filepath.Join(t.TempDir(), "conns.csv")
	n, err := exportBuffer().ExportCSV(path)
	if err != nil || n != 1 {
		t.Fatalf("ExportCSV = %d, %v; want 1, nil", n, err)
	}
	f, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	rows, err := csv.NewReader(f).ReadAll()
	if err != nil || len(rows) != 2 || rows[1][3] != "1.1.1.1" {
		t.Errorf("exported %q, %v; want the header and one row for 1.1.1.1", rows, err)
	}
}

// TestExportWriteErrors: an export that can't be written (a full disk:
// /dev/full fails every write with ENOSPC) says so. The CSV export used to
// report its rows as written: its error was read before the deferred Flush
// that does the writing.
func TestExportWriteErrors(t *testing.T) {
	if _, err := os.Stat("/dev/full"); err != nil {
		t.Skip("no /dev/full")
	}
	b := exportBuffer()
	if n, err := b.ExportCSV("/dev/full"); err == nil {
		t.Errorf("ExportCSV to a full disk = %d, nil; want an error", n)
	}
	if n, err := b.ExportJSON("/dev/full"); err == nil {
		t.Errorf("ExportJSON to a full disk = %d, nil; want an error", n)
	}
}
