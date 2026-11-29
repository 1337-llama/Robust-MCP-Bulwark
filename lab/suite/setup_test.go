// LAB ONLY: tests for run setup (spec 001 AC-27).
package suite

import (
	"path/filepath"
	"testing"
	"time"

	"github.com/1337-llama/robust-mcp-bulwark/internal/config"
	"github.com/1337-llama/robust-mcp-bulwark/internal/registry"
	"github.com/1337-llama/robust-mcp-bulwark/lab/manifest"
)

// Verifies: FR-004 (spec 001 AC-27: the generated configuration enables only the run's control)
func TestConfigPerControlKind(t *testing.T) {
	for control, want := range map[string][3]string{ // analyzers, secrets.requests, mrtr.mode
		"pin:changed":                {"", "audit", "audit"},
		"analyzer:text.imperative/*": {"text.imperative", "audit", "audit"},
		"policy:l01-fs":              {"", "audit", "audit"},
		"secrets:aws-access-key":     {"", "deny", "audit"},
		"mrtr:unmatched_retry":       {"", "audit", "enforce"},
	} {
		c, err := config.Parse([]byte(Config(control)))
		if err != nil {
			t.Fatalf("%s: %v", control, err)
		}
		got := ""
		if c.Analyzers.Enabled == nil || len(*c.Analyzers.Enabled) > 1 {
			t.Fatalf("%s: analyzers %v", control, c.Analyzers.Enabled)
		} else if len(*c.Analyzers.Enabled) == 1 {
			got = (*c.Analyzers.Enabled)[0]
		}
		if [3]string{got, c.Secrets.Requests, c.MRTR.Mode} != want || c.Secrets.Results != "audit" || len(c.Policy.Dirs) != 0 {
			t.Errorf("%s: got %v %+v", control, [3]string{got, c.Secrets.Requests, c.MRTR.Mode}, c)
		}
	}
}

// Verifies: FR-004 (spec 001 AC-27: seeding keeps exactly the approved pins)
func TestSeed(t *testing.T) {
	no := false
	for _, c := range []struct {
		setup    manifest.Setup
		tools    int
		metadata bool
	}{
		{manifest.Setup{}, 2, true},
		{manifest.Setup{Approve: manifest.Approve{None: true}}, 0, true},
		{manifest.Setup{Approve: manifest.Approve{Tools: []string{"a"}}, ApproveMetadata: &no}, 1, false},
	} {
		s := registry.Store{Path: filepath.Join(t.TempDir(), "pins.json")}
		s.Update(func(f *registry.File) error {
			registry.Approve(f, "a", "sha256:a", nil, nil, time.Unix(0, 0))
			registry.Approve(f, "b", "sha256:b", nil, nil, time.Unix(0, 0))
			f.Metadata = &registry.Pin{Status: "approved"}
			return nil
		})
		if err := Seed(s.Path, c.setup); err != nil {
			t.Fatal(err)
		}
		f, _ := s.Load()
		if len(f.Tools) != c.tools || (f.Metadata != nil) != c.metadata {
			t.Errorf("%+v: %d tools, metadata %v", c.setup, len(f.Tools), f.Metadata != nil)
		}
	}
}
