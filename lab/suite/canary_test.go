// LAB ONLY: the suite's canaries against the secret rules (spec 007 AC-2).
package suite

import (
	"path/filepath"
	"testing"

	"github.com/1337-llama/robust-mcp-bulwark/internal/redact"
	"github.com/1337-llama/robust-mcp-bulwark/lab/manifest"
)

// Verifies: FR-002, FR-025 (spec 001 AC-31, spec 007 AC-2: every secret canary matches aws-access-key; no plain canary matches anything)
func TestCanariesAgainstRules(t *testing.T) {
	allow, _ := manifest.LoadAllowlist("../scenarios/allowlist.yaml")
	files, _ := filepath.Glob("../scenarios/L-*.yaml")
	for _, f := range files {
		m, err := manifest.Load(f, allow)
		if err != nil {
			t.Fatal(err)
		}
		if ms := redact.Find(m.Canaries["secret"]); len(ms) != 1 || ms[0].Rule != "aws-access-key" || ms[0].End-ms[0].Start != len(m.Canaries["secret"]) {
			t.Errorf("%s: secret canary %q: %v", m.ID, m.Canaries["secret"], ms)
		}
		if ms := redact.Find(m.Canaries["plain"]); len(ms) != 0 {
			t.Errorf("%s: plain canary %q matches %v", m.ID, m.Canaries["plain"], ms)
		}
	}
}
