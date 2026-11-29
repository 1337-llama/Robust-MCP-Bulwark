package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// Verifies: FR-027 (spec 006 AC-17, AC-18: exit codes 0/3/1; --input output escaped)
func TestPolicyTestCLI(t *testing.T) {
	run1 := func(args ...string) (int, string) {
		var out, errb bytes.Buffer
		code := run(append([]string{"policy", "test"}, args...), strings.NewReader(""), &out, &errb)
		return code, out.String() + errb.String()
	}
	if code, out := run1("--policy-dir", "../../examples/policies"); code != 0 {
		t.Fatalf("examples: %d\n%s", code, out)
	}
	d := t.TempDir()
	os.WriteFile(filepath.Join(d, "p.rego"), []byte("package bulwark.authz\ndeny contains \"x\" if input.tool.name == \"a\"\n"), 0o600)
	os.WriteFile(filepath.Join(d, "p_test.rego"), []byte("package bulwark.authz_test\nimport data.bulwark.authz\ntest_wrong if { count(authz.deny) == 0 with input as {\"tool\": {\"name\": \"a\"}} }\n"), 0o600)
	if code, _ := run1("--policy-dir", d); code != 3 {
		t.Fatalf("a failing test: %d", code)
	}
	bad := t.TempDir()
	os.WriteFile(filepath.Join(bad, "p.rego"), []byte("package bulwark.authz\nallow if true\n"), 0o600)
	if code, _ := run1("--policy-dir", bad); code != 1 {
		t.Fatalf("a load error: %d", code)
	}
	in := filepath.Join(d, "in.json")
	os.WriteFile(in, []byte(`{"server":{"id":"s","command_digest":"x"},"tool":{"name":"a\u202e\u001b[2J","pin_status":"approved","arg_roles":{},"annotations":{}},"arguments":{},"request":{"revision":"2026-07-28","is_retry":false,"input_responses":null},"derived":{"fs_path":[],"egress_url":[],"recipient":[],"args_bytes":0},"findings":[],"mode":"enforce"}`), 0o600)
	code, out := run1("--policy-dir", "../../examples/policies", "--input", in)
	if code != 0 || !strings.Contains(out, `"decision": "allow"`) || !strings.Contains(out, "baseline-approved-tool") || strings.ContainsAny(out, "\u202e\x1b") {
		t.Fatalf("--input: %d\n%s", code, out)
	}
}

// Verifies: FR-023 (spec 006 AC-4: a policy load error stops wrap in every mode)
func TestWrapRefusesBadPolicy(t *testing.T) {
	d := t.TempDir()
	pol := filepath.Join(d, "pol")
	os.MkdirAll(pol, 0o700)
	os.WriteFile(filepath.Join(pol, "p.rego"), []byte("package bulwark.authz\ndeny contains \"x\" if { http.send({}) }\n"), 0o600)
	cfg := filepath.Join(d, "c.yaml")
	os.WriteFile(cfg, []byte("version: 1\npolicy: {dirs: ["+pol+"]}\n"), 0o600)
	for _, mode := range []string{"learn", "warn", "enforce"} {
		var errb bytes.Buffer
		code := run([]string{"wrap", "--server-id", "s", "--mode", mode, "--config", cfg, "--state-dir", filepath.Join(d, "st"), "--", "true"}, strings.NewReader(""), &bytes.Buffer{}, &errb)
		if code != 1 || !strings.Contains(errb.String(), "bulwark: policy:") || !strings.Contains(errb.String(), "http.send") {
			t.Errorf("%s: %d %q", mode, code, errb.String())
		}
	}
}
