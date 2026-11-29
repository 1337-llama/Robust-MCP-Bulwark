// LAB ONLY: run setup for warn and enforce cells (spec 001 AC-27): pin
// seeding and a configuration that enables only the run's control.
package suite

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/1337-llama/robust-mcp-bulwark/lab/manifest"
)

// ObservationSteps is the observation pass: the server's initial metadata
// and tool definitions, before any call can change them (plan.md step 2).
func ObservationSteps() []manifest.Step {
	return []manifest.Step{{Discover: &struct{}{}}, {ListTools: &struct{}{}}}
}

// Config returns a configuration that enables only the run's control (plan.md table).
func Config(control string, argRoles map[string]map[string]string, policyDir string) string {
	analyzers, requests, mrtr := "[]", "audit", "audit"
	switch kind, rest, _ := strings.Cut(control, ":"); kind {
	case "analyzer":
		analyzers = "[" + strings.TrimSuffix(rest, "/*") + "]"
	case "secrets":
		requests = "deny"
	case "mrtr":
		mrtr = "enforce"
	}
	out := "version: 1\nanalyzers: {enabled: " + analyzers + "}\nsecrets: {requests: " + requests + ", results: audit}\nmrtr: {mode: " + mrtr + "}\n"
	if policyDir != "" { // the run's rendered policy, and nothing else
		out += "policy: {dirs: [" + strconv.Quote(policyDir) + "]}\n"
	}
	if len(argRoles) > 0 { // a run's roles go into its configuration (decision 39)
		b, _ := json.Marshal(map[string]any{"lab": map[string]any{"arg_roles": argRoles}})
		out += "servers: " + string(b) + "\n" // JSON is YAML
	}
	return out
}

// RenderPolicy writes a run's policy template into dir with {{lab_dir}}
// replaced (spec 001 AC-27 step 1) and returns dir.
func RenderPolicy(tmpl, labDir, dir string) (string, error) {
	b, err := os.ReadFile(tmpl)
	if err != nil {
		return "", err
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return "", err
	}
	name := strings.TrimSuffix(filepath.Base(tmpl), ".tmpl")
	return dir, os.WriteFile(filepath.Join(dir, name), []byte(strings.ReplaceAll(string(b), "{{lab_dir}}", labDir)), 0o600)
}
