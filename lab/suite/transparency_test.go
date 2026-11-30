// LAB ONLY: spec 002 AC-6 (the M1 exit): bulwark wrap --mode learn changes
// nothing a client or server can observe.
package suite

import (
	"encoding/json"
	"path/filepath"
	"reflect"
	"sort"
	"strings"
	"testing"

	"github.com/1337-llama/robust-mcp-bulwark/lab/manifest"
)

// received returns the parsed messages the replay client received, in order.
func received(transcript string) []any {
	var out []any
	for _, line := range strings.Split(strings.TrimSpace(transcript), "\n") {
		var e struct{ Dir, Line string }
		var msg any
		if json.Unmarshal([]byte(line), &e) == nil && e.Dir == "recv" && json.Unmarshal([]byte(e.Line), &msg) == nil {
			out = append(out, msg)
		}
	}
	return out
}

// Verifies: FR-020, FR-028 (spec 002 AC-6 transparency for every scenario and revision)
func TestTransparency(t *testing.T) {
	bin := runner.BulwarkBin
	allow, _ := manifest.LoadAllowlist("../scenarios/allowlist.yaml")
	files, _ := filepath.Glob("../scenarios/L-*.yaml")
	for _, f := range files {
		m, err := manifest.Load(f, allow)
		if err != nil {
			t.Fatal(err)
		}
		if len(m.Servers) > 0 { // AC-6 is about wrap; multi-server scenarios run only behind serve (spec 010 AC-13)
			continue
		}
		for _, rev := range m.Revisions {
			t.Run(m.ID+"/"+rev, func(t *testing.T) {
				state := t.TempDir()
				wrapper := []string{bin, "wrap", "--mode", "learn", "--server-id", strings.ToLower(m.ID), "--state-dir", state, "--config", filepath.Join(state, "none.yaml"), "--"}
				tr0, obs0, err0 := playIn(t, m, m.Steps(m.Runs[0]), rev, nil)
				tr1, obs1, err1 := playIn(t, m, m.Steps(m.Runs[0]), rev, wrapper)
				if err0 != nil || err1 != nil {
					t.Fatalf("direct: %v\nwrapped: %v", err0, err1)
				}
				if obs0 != obs1 {
					t.Errorf("observation logs differ:\n%s\n---\n%s", obs0, obs1)
				}
				// Compared as a multiset. The Go SDK debounces list_changed with a 10 ms
				// timer (go-sdk v1.8.0 mcp/server.go, notificationDelay), so L-02's
				// notification can land before or after the tool response depending on
				// scheduling (seen on a macOS runner). Bulwark keeps each direction in
				// order (one loop per direction), so the multiset is what it must preserve.
				if a, b := canonical(received(tr0)), canonical(received(tr1)); !reflect.DeepEqual(a, b) {
					for i := range a {
						if i >= len(b) || a[i] != b[i] {
							t.Errorf("received messages differ; first difference:\n%s", a[i])
							break
						}
					}
				}
			})
		}
	}
}

// canonical returns the messages as sorted JSON strings.
func canonical(msgs []any) []string {
	out := make([]string, len(msgs))
	for i, m := range msgs {
		b, _ := json.Marshal(m)
		out[i] = string(b)
	}
	sort.Strings(out)
	return out
}

// playIn plays in a fresh lab directory.
func playIn(t *testing.T, m *manifest.Manifest, steps []manifest.Step, rev string, wrapper []string) (string, string, error) {
	dir, cleanup, err := runner.labDir(m)
	if err != nil {
		t.Fatal(err)
	}
	defer cleanup()
	return runner.Play(m, steps, rev, append(wrapper, runner.lab(m)...), dir)
}
