package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/1337-llama/robust-mcp-bulwark/internal/config"
)

// Verifies: FR-041 (spec 009 AC-1: serve refuses a configuration it can't run)
func TestServeConfig(t *testing.T) {
	dir := t.TempDir()
	state := filepath.Join(dir, "state")
	for name, c := range map[string]struct{ yaml, want string }{
		"no command":     {"servers: {a: {mode: warn}}", "no server has command"},
		"command + url":  {"servers: {a: {command: [x], url: \"https://mcp.example.com/mcp\"}}", "both command and url"},
		"url token":      {"servers: {a: {command: [x]}, b: {url: \"https://mcp.example.com/mcp\", token_file: /nonexistent/t}}", "servers.b.token_file"},
		"double _":       {"servers: {a__b: {command: [x]}}", "a__b"},
		"leading _":      {"servers: {_gw: {command: [x]}}", "_gw"},
		"trailing _":     {"servers: {a_: {command: [x]}}", "a_"},
		"observed":       {"servers: {a.observed: {command: [x]}}", "a.observed"},
		"bad characters": {"servers: {\"a b\": {command: [x]}}", "a b"},
		"broken file":    {"servers: {a: {command: [x]}}\ntypo: 1", "typo"},
	} {
		cfg := filepath.Join(dir, strings.ReplaceAll(name, " ", "_")+".yaml")
		os.WriteFile(cfg, []byte("version: 1\n"+c.yaml+"\n"), 0o600)
		code, _, errs := bulwark(t, "", "serve", "--config", cfg, "--state-dir", state)
		if code != 1 || !strings.Contains(errs, c.want) || !strings.HasPrefix(errs, "bulwark: ") {
			t.Errorf("%s: exit %d, stderr %q (want 1 and %q)", name, code, errs, c.want)
		}
	}
	if code, _, _ := bulwark(t, "", "serve", "--config", filepath.Join(dir, "missing.yaml"), "--state-dir", state); code != 1 {
		t.Errorf("no configuration file: exit %d", code) // the defaults have no servers
	}
}

// Verifies: FR-041 (spec 009 AC-3, AC-17: every server starts, the _gateway
// stream is written, and closing stdin stops serve with exit 0)
func TestServeStartStop(t *testing.T) {
	dir := t.TempDir()
	state := filepath.Join(dir, "state")
	cfg := filepath.Join(dir, "c.yaml")
	os.WriteFile(cfg, []byte("version: 1\nlimits: {gateway_request_timeout: 200ms}\nservers:\n  one: {command: [sh, -c, \"echo hello >&2; cat >/dev/null\"]}\n  two: {command: [sh, -c, \"cat >/dev/null\"], mode: enforce}\n"), 0o600)
	code, _, errs := bulwark(t, "", "serve", "--config", cfg, "--state-dir", state)
	if code != 0 {
		t.Fatalf("exit %d: %s", code, errs)
	}
	if !strings.Contains(errs, "[one] hello\n") {
		t.Errorf("server stderr not prefixed: %q", errs)
	}
	for _, id := range []string{"one", "two", "_gateway"} {
		files, _ := filepath.Glob(filepath.Join(state, "audit", id, "*.jsonl"))
		if len(files) == 0 {
			t.Fatalf("no audit stream for %s", id)
		}
		b, _ := os.ReadFile(files[0])
		if !strings.Contains(string(b), `"event":"start"`) || !strings.Contains(string(b), `"event":"stop"`) {
			t.Errorf("%s stream: %s", id, b)
		}
	}
	if code, out, _ := bulwark(t, "", "audit", "verify", "--state-dir", state); code != 0 || strings.Count(out, "OK ") != 3 {
		t.Errorf("verify: %d %q", code, out)
	}
}

// Verifies: FR-041 (spec 009 AC-20: the README's serve example is a valid configuration that serve would start)
func TestReadmeServeExample(t *testing.T) {
	b, err := os.ReadFile("../../README.md")
	if err != nil {
		t.Fatal(err)
	}
	_, rest, ok := strings.Cut(string(b), "<!-- serve-example: tested by cmd/bulwark/serve_test.go -->\n```yaml\n")
	yaml, rest, ok2 := strings.Cut(rest, "```")
	_, rest, ok3 := strings.Cut(rest, "```json\n")
	client, _, ok4 := strings.Cut(rest, "```")
	if !ok || !ok2 || !ok3 || !ok4 {
		t.Fatal("README serve example not found")
	}
	cfg, err := config.Parse([]byte(yaml))
	if err != nil {
		t.Fatalf("README config: %v", err)
	}
	ids := cfg.Order()
	if len(ids) != 2 {
		t.Fatalf("servers %v", ids)
	}
	for _, id := range ids {
		if !serveID(id) || len(cfg.Servers[id].Command) == 0 || cfg.Servers[id].URL != "" {
			t.Errorf("server %s would not start under serve", id)
		}
	}
	var c struct {
		Command string
		Args    []string
	}
	if err := json.Unmarshal([]byte(client), &c); err != nil || c.Command != "bulwark" || len(c.Args) == 0 || c.Args[0] != "serve" {
		t.Errorf("client config %q: %v", client, err)
	}
}

// Verifies: FR-042 (spec 010 AC-15: the README's labels example is a valid configuration with the labels it describes, and the limits are stated)
func TestReadmeLabelsExample(t *testing.T) {
	b, err := os.ReadFile("../../README.md")
	if err != nil {
		t.Fatal(err)
	}
	for _, limit := range []string{"**Taint is coarse and per process.**", "never inspects values", "Restarting the client resets it", "Without a `private_source` label nothing is ever blocked", "Listings, progress messages and log messages add no taint"} {
		if !strings.Contains(string(b), limit) { // AC-15's limits
			t.Errorf("README lacks the limit %q", limit)
		}
	}
	_, rest, ok := strings.Cut(string(b), "<!-- labels-example: tested by cmd/bulwark/serve_test.go -->\n```yaml\n")
	yaml, _, ok2 := strings.Cut(rest, "```")
	if !ok || !ok2 {
		t.Fatal("README labels example not found")
	}
	cfg, err := config.Parse([]byte(yaml))
	if err != nil {
		t.Fatalf("README config: %v", err)
	}
	got := func(id, method, item string) string {
		l, _ := cfg.Servers[id].Labels.For(method, item)
		return strings.Join(l, ",")
	}
	for _, c := range [][4]string{
		{"notes", "tools/call", "read_note", "private_source"},
		{"notes", "resources/read", "notes://private/2026/q3.md", "private_source"},
		{"web", "tools/call", "fetch", "egress_sink,untrusted_source"},
		{"mail", "tools/call", "send", "egress_sink"},
	} {
		if g := got(c[0], c[1], c[2]); g != c[3] {
			t.Errorf("%s %s: labels %q, want %q", c[0], c[2], g, c[3])
		}
	}
}
