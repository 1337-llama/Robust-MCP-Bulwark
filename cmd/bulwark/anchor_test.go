package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/1337-llama/robust-mcp-bulwark/internal/audit"
)

// auditState writes n records for each server into a fresh state directory and
// returns it and each server's audit file.
func auditState(t *testing.T, n int, ids ...string) (string, map[string]string) {
	t.Helper()
	state := t.TempDir()
	files := map[string]string{}
	for _, id := range ids {
		w, err := audit.Open(filepath.Join(state, "audit", id), filepath.Join(state, "audit.key"), time.Now)
		if err != nil {
			t.Fatal(err)
		}
		for i := 0; i < n; i++ {
			w.Write(audit.Record{Event: "call_decision", ServerID: id})
		}
		w.Close()
		f, _ := filepath.Glob(filepath.Join(state, "audit", id, "*.jsonl"))
		files[id] = f[0]
	}
	return state, files
}

// Verifies: FR-047 (spec 013 AC-1 to AC-3: one RFC 8785 line per file in path order,
// --server-id, a partial last line ignored, a failed sync reported, a broken file reported and skipped, an
// empty file skipped, no files exit 1)
func TestCheckpoint(t *testing.T) {
	state, files := auditState(t, 3, "a", "b")
	code, out, errs := bulwark(t, "", "audit", "checkpoint", "--state-dir", state)
	lines := strings.Split(strings.TrimSuffix(out, "\n"), "\n")
	if code != 0 || errs != "" || len(lines) != 2 {
		t.Fatalf("exit %d, %q, %q", code, out, errs)
	}
	for i, id := range []string{"a", "b"} {
		var a audit.Anchor
		if err := json.Unmarshal([]byte(lines[i]), &a); err != nil || string(a.Line()) != lines[i] {
			t.Fatalf("line %q is not canonical: %v", lines[i], err)
		}
		_, head, _ := audit.Head(mustOpen(t, files[id]))
		if a.Records != 3 || a.Head != head || a.Stream != id+"/"+filepath.Base(files[id]) {
			t.Errorf("anchor %+v", a)
		}
		if _, err := time.Parse(time.RFC3339, a.At); err != nil || !strings.HasSuffix(a.At, "Z") {
			t.Errorf("at %q", a.At)
		}
	}
	if _, out, _ := bulwark(t, "", "audit", "checkpoint", "--state-dir", state, "--server-id", "b"); strings.Count(out, "\n") != 1 || !strings.Contains(out, `"stream":"b/`) {
		t.Errorf("--server-id: %q", out)
	}
	f, _ := os.OpenFile(files["a"], os.O_WRONLY|os.O_APPEND, 0)
	f.WriteString(`{"v":1,"seq":4,"half`) // a record being written
	f.Close()
	if _, out, _ := bulwark(t, "", "audit", "checkpoint", "--state-dir", state, "--server-id", "a"); !strings.Contains(out, `"records":3`) {
		t.Errorf("partial last line: %q", out)
	}
	b, _ := os.ReadFile(files["b"])
	os.WriteFile(files["b"], []byte(strings.Replace(string(b), `"seq":2`, `"seq":9`, 1)), 0o600)
	os.WriteFile(filepath.Join(state, "audit", "b", "empty.jsonl"), nil, 0o600)
	code, out, errs = bulwark(t, "", "audit", "checkpoint", "--state-dir", state)
	if code != 3 || strings.Count(out, "\n") != 1 || !strings.Contains(out, `"stream":"a/`) || !strings.HasPrefix(errs, "BROKEN b/"+filepath.Base(files["b"])+": ") || strings.Contains(errs, "empty") {
		t.Errorf("broken: exit %d, %q, %q", code, out, errs)
	}
	if code, _, errs := bulwark(t, "", "audit", "checkpoint", "--state-dir", t.TempDir()); code != 1 || !strings.HasPrefix(errs, "bulwark: ") {
		t.Errorf("no files: exit %d, %q", code, errs)
	}
	if os.Geteuid() != 0 { // root can open a read-only file for writing, so the sync can't fail
		os.Chmod(files["a"], 0o400)
		defer os.Chmod(files["a"], 0o600)
		if code, out, errs := bulwark(t, "", "audit", "checkpoint", "--state-dir", state, "--server-id", "a"); code != 3 || out != "" || !strings.Contains(errs, ": sync: ") {
			t.Errorf("a failed sync must be reported: exit %d, %q, %q", code, out, errs)
		}
	}
}

func mustOpen(t *testing.T, path string) *os.File {
	t.Helper()
	f, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { f.Close() })
	return f
}
