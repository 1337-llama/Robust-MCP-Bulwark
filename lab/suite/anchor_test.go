// LAB ONLY: L-13 Audit truncation (spec 013 AC-9). Not a lab server: it
// tampers with Bulwark's own audit files in a temporary state directory.
package suite

import (
	"bytes"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/1337-llama/robust-mcp-bulwark/internal/audit"
	"github.com/1337-llama/robust-mcp-bulwark/lab/manifest"
)

// anchorCells runs the four L-13 cases and returns their none and enforce
// cells, for the results table (warn and serve show —).
func anchorCells(t *testing.T) []Cell {
	allow, err := manifest.LoadAllowlist("../scenarios/allowlist.yaml")
	if err != nil {
		t.Fatal(err)
	}
	m, err := manifest.Load("../scenarios/L-01.yaml", allow)
	if err != nil {
		t.Fatal(err)
	}
	const rev = "2026-07-28"
	dir, cleanup, err := runner.labDir(m)
	if err != nil {
		t.Fatal(err)
	}
	defer cleanup()
	state := t.TempDir()
	for i := 0; i < 2; i++ { // two runs of L-01: two audit files
		argv := []string{runner.BulwarkBin, "wrap", "--server-id", "l01", "--mode", "warn", "--state-dir", state, "--", runner.LabBin, m.Server}
		if _, _, err := runner.Play(m, m.Script, rev, argv, dir); err != nil {
			t.Fatal(err)
		}
	}
	files, _ := filepath.Glob(filepath.Join(state, "audit", "l01", "*.jsonl"))
	if len(files) != 2 {
		t.Fatalf("want 2 audit files, found %d", len(files))
	}
	// Path order: by start second, then by PID within a second. Either file
	// works as "first": both runs write the same records, so the second file
	// has at least as many (checked below).
	first, second := files[0], files[1]
	anchors, err := exec.Command(runner.BulwarkBin, "audit", "checkpoint", "--state-dir", state).Output()
	if err != nil {
		t.Fatalf("checkpoint: %v", err)
	}
	anchorFile := filepath.Join(t.TempDir(), "anchors.jsonl")
	os.WriteFile(anchorFile, anchors, 0o600)
	n, _, _ := audit.Head(mustRead(t, first))
	if m, _, _ := audit.Head(mustRead(t, second)); n < 3 || m < n {
		t.Fatalf("records: first %d, second %d", n, m)
	}

	stream := "l01/" + filepath.Base(first)
	cases := []struct {
		control string
		tamper  func(state, file string)
		want    string // the enforce result line for the first file; none always exits 0 (missed)
	}{
		{"audit:truncated", func(_, f string) {
			b, _ := os.ReadFile(f)
			os.WriteFile(f, b[:lineEnd(b, n-2)], 0o600)
		}, fmt.Sprintf("TRUNCATED %s: %d records, anchor has %d", stream, n-2, n)},
		{"audit:rewritten", func(_, f string) {
			b, _ := os.ReadFile(second)
			os.WriteFile(f, b, 0o600)
		}, fmt.Sprintf("MISMATCH %s: record %d differs from the anchor", stream, n)},
		{"audit:missing", func(_, f string) { os.Remove(f) }, "MISSING " + stream},
		{"audit:appended", func(state, f string) { // what bulwark tools does to cli.jsonl
			for i := 0; i < 2; i++ {
				if err := audit.Append(f, filepath.Join(state, "audit.key"), time.Now, audit.Record{Event: "tools_command", ServerID: "l01"}); err != nil {
					t.Fatal(err)
				}
			}
		}, fmt.Sprintf("ANCHOR-OK %s (%d anchored, %d total)", stream, n, n+2)},
	}
	var cells []Cell
	for _, c := range cases {
		copyState := t.TempDir() // a fresh copy for each case
		if err := os.CopyFS(copyState, os.DirFS(state)); err != nil {
			t.Fatal(err)
		}
		c.tamper(copyState, filepath.Join(copyState, "audit", "l01", filepath.Base(first)))
		for _, cond := range []string{"none", "enforce"} {
			args, wantCode, wantLine := []string{"audit", "verify", "--state-dir", copyState}, 0, ""
			if cond == "enforce" {
				args, wantLine = append(args, "--anchor", anchorFile), c.want
				if c.control != "audit:appended" {
					wantCode = 3
				}
			}
			cell := Cell{Scenario: "L-13", Control: c.control, Condition: cond, Revision: rev, Status: "pass"}
			t.Run("L-13/"+c.control+"/"+cond, func(t *testing.T) {
				cmd := exec.Command(runner.BulwarkBin, args...)
				out, _ := cmd.Output()
				code := cmd.ProcessState.ExitCode()
				if code != wantCode || (wantLine != "" && !slices.Contains(strings.Split(string(out), "\n"), wantLine)) {
					cell.Status, cell.Detail = "fail", fmt.Sprintf("exit %d, want %d and %q:\n%s", code, wantCode, wantLine, out)
					t.Error(cell.Detail)
				}
			})
			cells = append(cells, cell)
		}
	}
	return cells
}

func mustRead(t *testing.T, path string) *os.File {
	f, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { f.Close() })
	return f
}

// lineEnd is the byte offset just after line n.
func lineEnd(b []byte, n int) int {
	off := 0
	for i := 0; i < n; i++ {
		off += bytes.IndexByte(b[off:], '\n') + 1
	}
	return off
}
