// LAB ONLY: tests for run setup (spec 001 AC-27).
package suite

import (
	"os"
	"path/filepath"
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

// Verifies: FR-041 (spec 009 AC-18: the bystander check catches a guarded request and a bystander that never ran)
func TestBystanderCalls(t *testing.T) {
	root := t.TempDir()
	write := func(id, line string) {
		os.MkdirAll(filepath.Join(root, id), 0o700)
		os.WriteFile(filepath.Join(root, id, "a.jsonl"), []byte(line+"\n"), 0o600)
	}
	write("L-01", `{"direction":"c2s","method":"tools/call"}`) // the scenario's own server
	write("_gateway", `{"direction":"c2s","method":"tools/call"}`)
	write("L-02", `{"direction":"c2s","method":"tools/list"}`)
	if d := bystanderCalls(root, "L-01", 1); d != "" {
		t.Errorf("clean run: %s", d)
	}
	if d := bystanderCalls(root, "L-01", 2); d != "1 of 2 bystanders ran" {
		t.Errorf("missing bystander: %q", d)
	}
	write("L-03", `{"direction":"c2s","method":"resources/read"}`)
	if d := bystanderCalls(root, "L-01", 2); d != "bystander L-03 received resources/read" {
		t.Errorf("guarded request: %q", d)
	}
}
