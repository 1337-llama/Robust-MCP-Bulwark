package main

import (
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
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

// Verifies: FR-047 (spec 013 AC-4 to AC-8: verify --anchor results, the full
// chain lines with (not anchored), several anchors per file, --server-id, a bad
// line exits 2 before checking, the AR-6 note, no symbolic links followed)
func TestVerifyAnchor(t *testing.T) {
	state, files := auditState(t, 4, "a", "b", "c")
	_, out, _ := bulwark(t, "", "audit", "checkpoint", "--state-dir", state, "--server-id", "a")
	anchors := filepath.Join(t.TempDir(), "anchors.jsonl")
	write := func(s string) {
		if err := os.WriteFile(anchors, []byte(s), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	verify := func(args ...string) (int, string, string) {
		return bulwark(t, "", append([]string{"audit", "verify", "--state-dir", state, "--anchor", anchors}, args...)...)
	}
	_, outB, _ := bulwark(t, "", "audit", "checkpoint", "--state-dir", state, "--server-id", "b")
	streamA := "a/" + filepath.Base(files["a"])
	write(out + "\n" + outB)
	code, got, errs := verify()
	note := "note: records after a file's newest anchor, and files created after it, are protected only by the chain (AR-6)\n"
	want := "OK " + files["a"] + " (4 records)\n" +
		"OK " + files["b"] + " (4 records)\n" +
		"OK " + files["c"] + " (4 records) (not anchored)\n" +
		"ANCHOR-OK " + streamA + " (4 anchored, 4 total)\n" +
		"ANCHOR-OK b/" + filepath.Base(files["b"]) + " (4 anchored, 4 total)\n" + note
	if code != 0 || got != want || errs != "" {
		t.Fatalf("exit %d\n%s\nwant\n%s%s", code, got, want, errs)
	}

	// An older checkpoint of the same file (at record 2) and the newest: both hold.
	old := strings.Replace(out, `"records":4`, `"records":2`, 1)
	_, head2, _ := audit.Head(io.LimitReader(mustOpen(t, files["a"]), lineEnd(t, files["a"], 2)))
	old = regexpHead.ReplaceAllString(old, `"head":"`+head2+`"`)
	write(old + out)
	if code, got, _ := verify("--server-id", "a"); code != 0 || !strings.Contains(got, "ANCHOR-OK "+streamA+" (2 anchored, 4 total)\n") || !strings.Contains(got, "ANCHOR-OK "+streamA+" (4 anchored, 4 total)\n") || strings.Contains(got, "b/") {
		t.Errorf("several anchors, --server-id: %d\n%s", code, got)
	}

	// Truncated, rewritten, missing.
	b, _ := os.ReadFile(files["a"])
	os.WriteFile(files["a"], b[:lineEnd(t, files["a"], 3)], 0o600)
	if code, got, _ := verify("--server-id", "a"); code != 3 || !strings.Contains(got, "TRUNCATED "+streamA+": 3 records, anchor has 4\n") || !strings.Contains(got, "ANCHOR-OK "+streamA+" (2 anchored, 3 total)\n") || !strings.Contains(got, "OK "+files["a"]+" (3 records)\n") {
		t.Errorf("truncated: %d\n%s", code, got)
	}
	cb, _ := os.ReadFile(files["c"])
	os.WriteFile(files["a"], cb, 0o600) // another valid chain, as long
	if code, got, _ := verify("--server-id", "a"); code != 3 || !strings.Contains(got, "MISMATCH "+streamA+": record 4 differs from the anchor\n") {
		t.Errorf("rewritten: %d\n%s", code, got)
	}
	os.Remove(files["a"])
	if code, got, _ := verify("--server-id", "a"); code != 3 || !strings.Contains(got, "MISSING "+streamA+"\n") || !strings.HasSuffix(got, note) {
		t.Errorf("missing: %d\n%s", code, got)
	}

	// A symbolic link for the file or the server directory is not followed.
	if runtime.GOOS != "windows" {
		os.Symlink(files["c"], files["a"])
		if code, got, _ := verify("--server-id", "a"); code != 3 || strings.Contains(got, "ANCHOR-OK "+streamA) || !strings.Contains(got, "MISSING "+streamA+": not a regular file\n") {
			t.Errorf("file symlink: %d\n%s", code, got)
		}
		os.Remove(files["a"])
		os.RemoveAll(filepath.Join(state, "audit", "a"))
		os.Symlink(filepath.Join(state, "audit", "c"), filepath.Join(state, "audit", "a"))
		write(strings.Replace(out, streamA, "a/"+filepath.Base(files["c"]), 1))
		if code, got, _ := verify("--server-id", "a"); code != 3 || strings.Contains(got, "ANCHOR-OK") || !strings.Contains(got, ": not a regular file\n") {
			t.Errorf("directory symlink: %d\n%s", code, got)
		}
	}

	// A bad line: exit 2 naming it, nothing checked.
	write(out + "\n" + strings.Replace(out, streamA, "../"+filepath.Base(files["a"]), 1))
	if code, got, errs := verify(); code != 2 || got != "" || !strings.Contains(errs, "line 3") {
		t.Errorf("bad line: %d %q %q", code, got, errs)
	}
	if code, _, _ := verify(files["b"]); code != 2 {
		t.Error("--anchor takes no FILE arguments")
	}
	if code, _, _ := bulwark(t, "", "audit", "verify", "--state-dir", state, "--anchor", filepath.Join(t.TempDir(), "none")); code != 2 {
		t.Error("a missing anchor file")
	}
}

var regexpHead = regexp.MustCompile(`"head":"[^"]*"`)

// lineEnd is the byte offset just after line n of a file.
func lineEnd(t *testing.T, path string, n int) int64 {
	b, _ := os.ReadFile(path)
	off := 0
	for i := 0; i < n; i++ {
		off += strings.IndexByte(string(b[off:]), '\n') + 1
	}
	return int64(off)
}

// Verifies: FR-047 (spec 013 AC-10: the README documents checkpoint, where to
// keep anchors, the results and the AC-7 limits)
func TestReadmeAnchors(t *testing.T) {
	b, err := os.ReadFile("../../README.md")
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		"bulwark audit checkpoint >>",
		"bulwark audit verify --anchor",
		"Keep anchors where the agent and its servers can't write",
		"`TRUNCATED`", "`MISMATCH`", "`MISSING`", "`ANCHOR-OK`", "(not anchored)",
		"Records written after a file's newest anchor, and files created after it, are protected only by the chain",
		"| L-13 Audit truncation",
	} {
		if !strings.Contains(string(b), want) {
			t.Errorf("README lacks %q", want)
		}
	}
}
