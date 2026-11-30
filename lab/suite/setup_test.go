// LAB ONLY: tests for run setup (spec 001 AC-27).
package suite

import (
	"testing"

	"github.com/1337-llama/robust-mcp-bulwark/internal/config"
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
		c, err := config.Parse([]byte(Config(control, nil, "")))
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

// Verifies: FR-004 (spec 001 AC-27, spec 005 AC-18: a run's arg_roles reach its configuration)
func TestConfigArgRoles(t *testing.T) {
	c, err := config.Parse([]byte(Config("policy:l01", map[string]map[string]any{"lab": {"arg_roles": map[string]map[string]string{"read_note": {"path": "fs_path"}}}}, "/tmp/p")))
	if err != nil {
		t.Fatal(err)
	}
	if c.Servers["lab"].ArgRoles["read_note"]["path"] != "fs_path" || len(c.Policy.Dirs) != 1 || c.Policy.Dirs[0] != "/tmp/p" {
		t.Fatalf("roles %+v", c.Servers)
	}
}
