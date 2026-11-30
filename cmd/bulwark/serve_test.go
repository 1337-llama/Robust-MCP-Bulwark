package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// Verifies: FR-041 (spec 009 AC-1: serve refuses a configuration it can't run)
func TestServeConfig(t *testing.T) {
	dir := t.TempDir()
	state := filepath.Join(dir, "state")
	for name, c := range map[string]struct{ yaml, want string }{
		"no command":     {"servers: {a: {mode: warn}}", "no server has command"},
		"command + url":  {"servers: {a: {command: [x], url: \"https://mcp.example.com/mcp\"}}", "both command and url"},
		"url":            {"servers: {a: {command: [x]}, b: {url: \"https://mcp.example.com/mcp\"}}", "url: needs spec 012"},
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
