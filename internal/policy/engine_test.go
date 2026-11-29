package policy

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func dir(t *testing.T, files map[string]string) string {
	d := t.TempDir()
	for n, s := range files {
		if err := os.WriteFile(filepath.Join(d, n), []byte(s), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return d
}

func input(status string) map[string]any {
	return map[string]any{
		"server":    map[string]any{"id": "fs", "command_digest": "sha256:x"},
		"tool":      map[string]any{"name": "read_file", "pin_status": status, "arg_roles": map[string]any{"path": "fs_path"}, "annotations": map[string]any{}},
		"arguments": map[string]any{"path": "/etc/passwd"},
		"request":   map[string]any{"revision": "2026-07-28", "is_retry": false, "input_responses": nil},
		"derived":   map[string]any{"fs_path": []any{map[string]any{"path": "/etc/passwd"}}, "egress_url": []any{}, "recipient": []any{}, "args_bytes": 21},
		"findings":  []any{},
		"mode":      "enforce",
	}
}

// Verifies: FR-023, NFR-014 (spec 006 AC-2: exactly the nondeterministic built-ins are removed, and using one fails to load)
func TestCapabilities(t *testing.T) {
	_, removed := Capabilities()
	want := "http.send io.jwt.decode_verify io.jwt.encode_sign io.jwt.encode_sign_raw json.match_schema json.verify_schema net.lookup_ip_addr opa.runtime rand.intn time.now_ns uuid.rfc4122"
	if got := strings.Join(removed, " "); got != want {
		t.Fatalf("removed built-ins changed on this OPA version (review it):\n got %s\nwant %s", got, want)
	}
	d := dir(t, map[string]string{"net.rego": "package bulwark.authz\ndeny contains \"x\" if { http.send({\"method\": \"get\", \"url\": \"https://example.com\"}) }\n"})
	if _, err := Load([]string{d}, true, 0); err == nil || !strings.Contains(err.Error(), "http.send") {
		t.Fatalf("http.send must fail to load: %v", err)
	}
}

// Verifies: FR-023 (spec 006 AC-1, AC-3, AC-3a: schema type checking, partial sets only, the package, _test.rego skipped)
func TestLoaderRules(t *testing.T) {
	for name, src := range map[string]string{
		"typo":     "package bulwark.authz\ndeny contains \"x\" if { some p in input.derived.fs_paht; p }\n",
		"complete": "package bulwark.authz\nallow if { true }\n",
		"package":  "package other\ndeny contains \"x\" if { false }\n",
		"syntax":   "package bulwark.authz\ndeny contains if {\n",
	} {
		if _, err := Load([]string{dir(t, map[string]string{"p.rego": src})}, true, 0); err == nil {
			t.Errorf("%s: loaded", name)
		}
	}
	d := dir(t, map[string]string{"p.rego": "package bulwark.authz\ndeny contains \"fs\" if { some p in input.derived.fs_path; not ok(p) }\nok(p) if startswith(p.path, \"/workspace/\")\n", "p_test.rego": "this is not rego"})
	if _, err := Load([]string{d}, true, 0); err != nil {
		t.Fatalf("a valid policy (and a skipped _test.rego): %v", err)
	}
}

// Verifies: FR-023, NFR-005 (spec 006 AC-5 to AC-7: combiner, baseline allow, fail closed on errors and timeouts)
func TestDecide(t *testing.T) {
	ctx := context.Background()
	load := func(src string, baseline bool, timeout time.Duration) *Engine {
		var dirs []string
		if src != "" {
			dirs = []string{dir(t, map[string]string{"p.rego": "package bulwark.authz\n" + src})}
		}
		e, err := Load(dirs, baseline, timeout)
		if err != nil {
			t.Fatal(err)
		}
		return e
	}
	cases := []struct {
		name, src      string
		baseline       bool
		status         string
		outcome, ctrls string
		reason         string
	}{
		{"baseline allows approved", "", true, "approved", "allow", "", ""},
		{"baseline does not allow pending", "", true, "pending", "deny", "policy:default-deny", ""},
		{"baseline off", "", false, "approved", "deny", "policy:default-deny", ""},
		{"deny wins over baseline", `deny contains "fs-workspace-only" if { some p in input.derived.fs_path; not ok(p) }` + "\nok(p) if startswith(p.path, \"/workspace/\")", true, "approved", "deny", "policy:fs-workspace-only", ""},
		{"two denies sorted", `deny contains "b" if true` + "\n" + `deny contains "a" if true`, true, "approved", "deny", "policy:a,policy:b", ""},
		{"ask", `ask contains "review" if true`, true, "approved", "approval_required", "policy:review", ""},
		{"operator allow", `allow contains "mine" if true`, false, "pending", "allow", "", ""},
		{"non-string entry", `deny contains 1 if true`, true, "approved", "deny", "policy:default-deny", "eval_error"},
		{"invalid regex", `deny contains "r" if regex.match("(", input.tool.name)`, true, "approved", "deny", "policy:default-deny", "eval_error"},
	}
	for _, c := range cases {
		d := load(c.src, c.baseline, 0).Decide(ctx, input(c.status))
		if d.Outcome != c.outcome || strings.Join(d.Controls, ",") != c.ctrls || d.Reason != c.reason {
			t.Errorf("%s: %+v", c.name, d)
		}
	}
	slow := load(`deny contains "slow" if { count([x | some x in numbers.range(1, 100000000)]) > 0 }`, true, time.Millisecond)
	if d := slow.Decide(ctx, input("approved")); d.Outcome != "deny" || d.Reason != "timeout" {
		t.Errorf("slow policy: %+v", d)
	}
	null := map[string]any{}
	for k, v := range input("approved") {
		null[k] = v
	}
	null["derived"] = map[string]any{"fs_path": []any{nil}, "egress_url": []any{}, "recipient": []any{}, "args_bytes": 0}
	helper := load(`deny contains "fs" if { some p in input.derived.fs_path; not ok(p) }`+"\nok(p) if startswith(p.path, \"/workspace/\")", true, 0)
	if d := helper.Decide(ctx, null); d.Outcome != "deny" || strings.Join(d.Controls, ",") != "policy:fs" {
		t.Errorf("AC-12: a null element must deny through the helper form: %+v", d)
	}
}

// Verifies: FR-023 (spec 006 AC-4: a missing policy directory, or one named with a glob character, fails to load)
func TestMissingPolicyDir(t *testing.T) {
	if _, err := Load([]string{filepath.Join(t.TempDir(), "nope")}, true, 0); err == nil {
		t.Fatal("a missing directory loaded")
	}
	d := filepath.Join(t.TempDir(), "p[1]")
	os.MkdirAll(d, 0o700)
	os.WriteFile(filepath.Join(d, "p.rego"), []byte("package bulwark.authz\ndeny contains \"x\" if true\n"), 0o600)
	e, err := Load([]string{d}, true, 0)
	if err != nil {
		t.Fatal(err)
	}
	if dec := e.Decide(context.Background(), input("approved")); dec.Outcome != "deny" {
		t.Fatalf("a directory named with [ ] must load its policies: %+v", dec)
	}
}

// Verifies: FR-024 (spec 006 AC-9: findings reach the policy input)
func TestFindingsInput(t *testing.T) {
	d := dir(t, map[string]string{"p.rego": "package bulwark.authz\ndeny contains \"high-finding\" if { some f in input.findings; f.severity == \"high\" }\n"})
	e, err := Load([]string{d}, true, 0)
	if err != nil {
		t.Fatal(err)
	}
	in := input("approved")
	in["findings"] = []any{map[string]any{"analyzer": "text.imperative", "rule": "r", "severity": "high", "location": "/description"}}
	if dec := e.Decide(context.Background(), in); dec.Outcome != "deny" {
		t.Fatalf("%+v", dec)
	}
}

// Verifies: FR-023 (spec 006 AC-4: a configured policy directory with no policies fails to load)
func TestEmptyPolicyDir(t *testing.T) {
	_, err := Load([]string{dir(t, map[string]string{"only_test.rego": "package bulwark.authz_test\n"})}, true, 0)
	if err == nil {
		t.Fatal("a directory with no policies loaded")
	}
	if !strings.Contains(err.Error(), "_test.rego files are tests, not policies") {
		t.Errorf("the error doesn't say why the test file didn't count: %v", err)
	}
}
