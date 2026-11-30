// LAB ONLY: the wrap vs serve audit equivalence test (spec 009 AC-2).
package suite

import (
	"encoding/json"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/1337-llama/robust-mcp-bulwark/lab/manifest"
)

var labDirName = regexp.MustCompile(`bulwark-lab-[0-9-]+`)

// records reads a server's audit stream without what differs between two runs
// by construction: timestamps, request IDs and sequence numbers, the hash
// chain, the per-state-directory MAC of the arguments, the server ID, the
// configuration digest (serve's file also names the command), and the unique
// part of the lab directory's name.
func records(t *testing.T, dir string) []string {
	t.Helper()
	files, _ := filepath.Glob(filepath.Join(dir, "*.jsonl"))
	var out []string
	for _, f := range files {
		b, _ := os.ReadFile(f)
		for _, line := range strings.Split(strings.TrimSpace(string(b)), "\n") {
			var r map[string]any
			if err := json.Unmarshal([]byte(labDirName.ReplaceAllString(line, "bulwark-lab-X")), &r); err != nil {
				t.Fatalf("%s: %v", f, err)
			}
			for _, k := range []string{"seq", "ts", "jsonrpc_id", "prev_hash", "hash", "args_mac", "server_id"} {
				delete(r, k)
			}
			if d, _ := r["detail"].(map[string]any); d != nil {
				delete(d, "config_digest")
			}
			n, _ := json.Marshal(r)
			out = append(out, string(n))
		}
	}
	return out
}

// Verifies: FR-041 (spec 009 AC-2: a server gets the same records under serve as under wrap)
func TestServeEquivalence(t *testing.T) {
	allow, err := manifest.LoadAllowlist("../scenarios/allowlist.yaml")
	if err != nil {
		t.Fatal(err)
	}
	m, err := manifest.Load("../scenarios/L-01.yaml", allow)
	if err != nil {
		t.Fatal(err)
	}
	r := runner
	r.KeepState = true
	for _, run := range m.Runs {
		got := map[string][]string{}
		for cond, id := range map[string]string{"enforce": "lab", "serve-enforce": m.ID} {
			status, detail, state := r.Cell(m, run, cond, "2026-07-28")
			defer os.RemoveAll(state)
			if status != "pass" {
				t.Fatalf("%s %s: %s %s", run.Control, cond, status, detail)
			}
			got[cond] = records(t, filepath.Join(state, "audit", id))
		}
		// serve's own server/discover probe (AC-4) is the one exchange wrap doesn't have.
		if s := got["serve-enforce"]; len(s) > 2 && strings.Contains(s[1], `"method":"server/discover"`) && strings.Contains(s[2], `"event":"metadata"`) {
			got["serve-enforce"] = append(s[:1:1], s[3:]...)
		} else {
			t.Errorf("%s: no discover probe after start: %v", run.Control, s)
		}
		w, s := strings.Join(got["enforce"], "\n"), strings.Join(got["serve-enforce"], "\n")
		if w != s {
			t.Errorf("%s: records differ\nwrap:\n%s\nserve:\n%s", run.Control, w, s)
		}
	}
}
