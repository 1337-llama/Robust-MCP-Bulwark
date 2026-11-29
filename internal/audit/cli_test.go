package audit

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

// Verifies: FR-021 (spec 005 AC-14: the CLI chain continues across invocations and verifies)
func TestAppendChain(t *testing.T) {
	dir := t.TempDir()
	path, key := filepath.Join(dir, "audit", "s", "cli.jsonl"), filepath.Join(dir, "audit.key")
	for i := 0; i < 3; i++ {
		if err := Append(path, key, time.Now, Record{Event: "pin_event", Detail: map[string]any{"i": i}}); err != nil {
			t.Fatal(err)
		}
	}
	f, _ := os.Open(path)
	defer f.Close()
	n, err := Verify(f)
	if err != nil || n != 3 {
		t.Fatalf("verified %d records: %v", n, err)
	}
}
