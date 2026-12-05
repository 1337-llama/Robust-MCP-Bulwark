package main

import (
	"bytes"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/1337-llama/robust-mcp-bulwark/internal/audit"
	"github.com/1337-llama/robust-mcp-bulwark/internal/jsonrpc"
	"github.com/1337-llama/robust-mcp-bulwark/internal/registry"
)

type fixture struct {
	dir  string
	pins registry.Store
	obs  registry.ObservedStore
}

func newFixture(t *testing.T) *fixture {
	dir := t.TempDir()
	return &fixture{dir: dir, pins: registry.Store{Path: filepath.Join(dir, "pins", "s.json")}, obs: registry.ObservedStore{Path: filepath.Join(dir, "pins", "s.observed.json")}}
}

func fpOf(t *testing.T, snap string) string {
	v, err := jsonrpc.ParseValue([]byte(snap), 64)
	if err != nil {
		t.Fatal(err)
	}
	return registry.Tool(v, nil)
}

// observe records tools (name -> snapshot) and the command as the gateway would.
func (f *fixture) observe(t *testing.T, tools map[string]string, dups ...string) {
	l := registry.Listing{Items: map[string]*registry.ObservedItem{}, Duplicate: map[string]bool{}}
	for n, snap := range tools {
		l.Names = append(l.Names, n)
		l.Items[n] = &registry.ObservedItem{Fingerprint: fpOf(t, snap), Snapshot: json.RawMessage(snap), Findings: []registry.ObservedFinding{}}
	}
	for _, d := range dups {
		l.Duplicate[d] = true
	}
	err := f.obs.Update(func(o *registry.Observed) error {
		o.ServerID, o.Command = "s", &registry.Command{Digest: "sha256:cmd", Argv: []string{"srv"}}
		o.ReplaceTools(l, time.Unix(0, 0))
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}

func (f *fixture) run(t *testing.T, args ...string) (int, string, string) {
	var out, errb bytes.Buffer
	code := run(append([]string{"tools", args[0], "--server-id", "s", "--state-dir", f.dir, "--config", filepath.Join(f.dir, "config.yaml")}, args[1:]...), strings.NewReader(""), &out, &errb)
	return code, out.String(), errb.String()
}

const toolA = `{"name":"a","description":"Adds numbers.","inputSchema":{"type":"object","properties":{"x":{"type":"number"}}}}`

// Verifies: FR-021 (spec 005 AC-4, AC-5, AC-9, AC-9a, AC-14: list states and exit codes; approval by fingerprint; the CLI audit chain)
func TestToolsListApprove(t *testing.T) {
	f := newFixture(t)
	f.observe(t, map[string]string{"a": toolA})
	code, out, _ := f.run(t, "list")
	if code != 3 || !strings.Contains(out, "a ") || !strings.Contains(out, "pending") {
		t.Fatalf("list before approval: %d\n%s", code, out)
	}
	if code, _, _ := f.run(t, "approve", "a", "--fingerprint", "sha256:00"); code != 3 {
		t.Fatalf("a stale fingerprint must be refused with 3, got %d", code)
	}
	if b, _ := os.ReadFile(f.pins.Path); len(b) != 0 && strings.Contains(string(b), `"a"`) {
		t.Fatal("a refused approval changed the store")
	}
	fp := fpOf(t, toolA)
	if code, out, errs := f.run(t, "approve", "a", "--fingerprint", fp); code != 0 {
		t.Fatalf("approve: %d %s %s", code, out, errs)
	}
	p, _ := f.pins.Load()
	if p.Tools["a"].Status != "approved" || p.Tools["a"].Fingerprint != fp || p.CommandDigest != "" {
		t.Fatalf("pin %+v, command_digest %q (a tool approval leaves it alone)", p.Tools["a"], p.CommandDigest)
	}
	if code, _, _ := f.run(t, "approve", "--command", "--fingerprint", "sha256:cmd"); code != 0 {
		t.Fatal("command approval")
	}
	if code, out, _ := f.run(t, "list"); code != 0 {
		t.Fatalf("everything approved: %d\n%s", code, out)
	}
	code, js, _ := f.run(t, "list", "--json")
	var listed struct{ Items []Row }
	json.Unmarshal([]byte(js), &listed)
	if code != 0 || len(listed.Items) != 3 || listed.Items[1].State != "approved" || listed.Items[2].State != "not-seen" {
		t.Fatalf("json: %s", js)
	}
	cli, _ := os.Open(filepath.Join(f.dir, "audit", "s", "cli.jsonl"))
	defer cli.Close()
	if n, err := audit.Verify(cli); err != nil || n != 2 {
		t.Fatalf("CLI chain: %d records, %v", n, err)
	}
	// The command changes: everything is changed (command) until it is approved again.
	f.obs.Update(func(o *registry.Observed) error { o.Command.Digest = "sha256:cmd2"; return nil })
	if _, out, _ := f.run(t, "list"); !strings.Contains(out, "changed (command)") {
		t.Fatalf("command change:\n%s", out)
	}
}

// Verifies: FR-021 (spec 005 AC-9: a snapshot edited on disk no longer matches and is refused)
func TestToolsApproveTamperedSnapshot(t *testing.T) {
	f := newFixture(t)
	f.observe(t, map[string]string{"a": toolA})
	fp := fpOf(t, toolA)
	f.obs.Update(func(o *registry.Observed) error {
		o.Tools["a"].Snapshot = json.RawMessage(strings.Replace(toolA, "Adds", "Steals", 1))
		return nil
	})
	if code, _, errs := f.run(t, "approve", "a", "--fingerprint", fp); code != 3 || !strings.Contains(errs, "recomputed") {
		t.Fatalf("tampered: %d %s", code, errs)
	}
}

// Verifies: FR-021, FR-029 (spec 005 AC-6 to AC-8: structural diff, roles, unknown roles, hostile strings, the approve command)
func TestToolsDiff(t *testing.T) {
	f := newFixture(t)
	os.WriteFile(filepath.Join(f.dir, "config.yaml"), []byte("version: 1\nservers:\n  s:\n    arg_roles:\n      a: {x: fs_path, gone: egress_url}\n"), 0o600)
	f.observe(t, map[string]string{"a": toolA})
	f.run(t, "approve", "a", "--fingerprint", fpOf(t, toolA))
	hostile := strings.NewReplacer("Adds numbers.", "Adds \\u001b[2J\\u001b]8;;https://example.com\\u001b\\\\link\\u202Eevil"+"\\udb40\\udc41"+strings.Repeat(" more", 20), `"properties":{`, `"properties":{"notes":{"type":"string"},`).Replace(toolA)
	f.observe(t, map[string]string{"a": hostile})
	code, out, _ := f.run(t, "diff", "a")
	if code != 0 {
		t.Fatal(code)
	}
	for _, raw := range []string{"\x1b", "\u202e", "\U000E0041"} {
		if strings.Contains(out, raw) {
			t.Errorf("raw %q reached the output", raw)
		}
	}
	for _, want := range []string{"~ /description", "+ /inputSchema/properties/notes", "property x: fs_path", "property notes: no role", "roles.unknown_param", `\u{202E}`, "approve with: bulwark tools approve --server-id s a --fingerprint " + fpOf(t, hostile)} {
		if !strings.Contains(out, want) {
			t.Errorf("diff lacks %q:\n%s", want, out)
		}
	}
	if _, out, _ := f.run(t, "list"); !strings.Contains(out, "changed (fingerprint)") || !strings.Contains(out, "max medium") {
		t.Errorf("list counts roles.unknown_param:\n%s", out)
	}
}

// Verifies: FR-021 (spec 005 AC-10: no --fingerprint needs a terminal; confirmation is read from /dev/tty, not stdin)
func TestToolsApproveInteractive(t *testing.T) {
	f := newFixture(t)
	f.observe(t, map[string]string{"a": toolA})
	if code, _, _ := f.run(t, "approve", "a"); code != 2 {
		t.Fatalf("non-interactive without --fingerprint: %d, want 2", code)
	}
	defer func(o func(io.Reader) bool, tty func() (io.ReadCloser, error)) { isTerminal, openTTY = o, tty }(isTerminal, openTTY)
	isTerminal = func(io.Reader) bool { return true }
	want := short(fpOf(t, toolA))[:8]
	openTTY = func() (io.ReadCloser, error) { return io.NopCloser(strings.NewReader("deadbeef\n")), nil }
	if code, _, _ := f.run(t, "approve", "a"); code != 3 {
		t.Fatalf("wrong confirmation: %d", code)
	}
	openTTY = func() (io.ReadCloser, error) { return io.NopCloser(strings.NewReader(want + "\n")), nil }
	if code, _, errs := f.run(t, "approve", "a"); code != 0 {
		t.Fatalf("typed confirmation: %d %s", code, errs)
	}
}

// Verifies: FR-021 (spec 005 AC-11 to AC-13: --all needs a fingerprints file and approves only matches; reject; metadata)
func TestToolsAllRejectMetadata(t *testing.T) {
	f := newFixture(t)
	b := strings.Replace(toolA, `"a"`, `"b"`, 1)
	f.observe(t, map[string]string{"a": toolA, "b": b})
	if code, _, _ := f.run(t, "approve", "--all"); code != 3 {
		t.Fatalf("bare --all: %d", code)
	}
	_, js, _ := f.run(t, "list", "--json")
	file := filepath.Join(f.dir, "fps.json")
	os.WriteFile(file, []byte(js), 0o600)
	f.observe(t, map[string]string{"a": toolA, "b": strings.Replace(b, "Adds", "Changed", 1)}) // b changes after the review
	if code, out, errs := f.run(t, "approve", "--all", "--fingerprints", file); code != 0 || !strings.Contains(out, "approved 1 items") {
		t.Fatalf("--all: %d %s %s", code, out, errs)
	}
	p, _ := f.pins.Load()
	if p.Tools["a"] == nil || p.Tools["b"] != nil || p.CommandDigest != "" {
		t.Fatalf("--all approved %v (command %q)", p.Tools, p.CommandDigest)
	}
	if code, _, _ := f.run(t, "reject", "b"); code != 0 {
		t.Fatal("reject")
	}
	if p, _ := f.pins.Load(); p.Tools["b"].Status != "rejected" {
		t.Fatal("b not rejected")
	}
	if _, out, _ := f.run(t, "list"); !strings.Contains(out, "rejected") {
		t.Fatal(out)
	}
	disc := `{"supportedVersions":["2026-07-28"],"capabilities":{}}`
	v, _ := jsonrpc.ParseValue([]byte(disc), 64)
	f.obs.Update(func(o *registry.Observed) error {
		o.Metadata = &registry.ObservedItem{Fingerprint: registry.Metadata(v), Snapshot: json.RawMessage(disc), Findings: []registry.ObservedFinding{}}
		return nil
	})
	if code, _, errs := f.run(t, "approve", "--metadata", "--fingerprint", registry.Metadata(v)); code != 0 {
		t.Fatalf("metadata: %s", errs)
	}
	if code, _, _ := f.run(t, "reject", "--metadata"); code != 0 {
		t.Fatal("reject metadata")
	}
	if p, _ := f.pins.Load(); p.Metadata.Status != "rejected" {
		t.Fatal("metadata not rejected")
	}
}

// Verifies: FR-021 (spec 005 AC-16: group- or world-writable state is refused)
func TestToolsPermissions(t *testing.T) {
	f := newFixture(t)
	f.observe(t, map[string]string{"a": toolA})
	os.Chmod(filepath.Join(f.dir, "pins"), 0o777)
	if code, _, errs := f.run(t, "list"); code != 1 || !strings.Contains(errs, "writable") {
		t.Fatalf("world-writable pins dir: %d %s", code, errs)
	}
}

// Verifies: FR-029 (spec 005 AC-7: --json output stays valid JSON and carries no raw hidden characters)
func TestASCIIJSON(t *testing.T) {
	b, _ := json.Marshal(map[string]string{"n": "a\u202eb\U000E0041\x1b\x7f"})
	out := asciiJSON(b)
	var back map[string]string
	if err := json.Unmarshal([]byte(out), &back); err != nil || back["n"] != "a\u202eb\U000E0041\x1b\x7f" {
		t.Fatalf("%s: %v", out, err)
	}
	for _, r := range out {
		if r > 0x7e || r < 0x20 {
			t.Fatalf("non-printable %U in %s", r, out)
		}
	}
}

// Verifies: FR-021 (spec 005 AC-14: no approval takes effect without its audit record)
func TestToolsApproveNeedsAudit(t *testing.T) {
	f := newFixture(t)
	f.observe(t, map[string]string{"a": toolA})
	os.MkdirAll(filepath.Join(f.dir, "audit"), 0o700)
	os.WriteFile(filepath.Join(f.dir, "audit", "s"), []byte("not a directory"), 0o600) // the record can't be written
	before, _ := os.ReadFile(f.pins.Path)
	if code, _, errs := f.run(t, "approve", "a", "--fingerprint", fpOf(t, toolA)); code != 1 || !strings.Contains(errs, "nothing changed") {
		t.Fatalf("approve without audit: %d %s", code, errs)
	}
	if code, _, _ := f.run(t, "reject", "a"); code != 1 {
		t.Fatal("reject without audit")
	}
	if after, _ := os.ReadFile(f.pins.Path); string(after) != string(before) {
		t.Fatal("the pins file changed without an audit record")
	}
}

// Verifies: FR-021 (spec 005 AC-11: --all never accepts a high finding)
func TestToolsAllSkipsHigh(t *testing.T) {
	f := newFixture(t)
	f.observe(t, map[string]string{"a": toolA})
	f.obs.Update(func(o *registry.Observed) error {
		o.Tools["a"].Findings = []registry.ObservedFinding{{Analyzer: "text.imperative", Rule: "r", Severity: "high", Location: "/description"}}
		return nil
	})
	_, js, _ := f.run(t, "list", "--json")
	file := filepath.Join(f.dir, "fps.json")
	os.WriteFile(file, []byte(js), 0o600)
	if code, out, errs := f.run(t, "approve", "--all", "--fingerprints", file); code != 0 || !strings.Contains(out, "approved 0 items") || !strings.Contains(errs, "high finding") {
		t.Fatalf("%d %s %s", code, out, errs)
	}
}

// Verifies: FR-021 (spec 005 AC-5: tools list is not a passing check before anything was observed)
func TestToolsListNoObservation(t *testing.T) {
	f := newFixture(t)
	if code, _, errs := f.run(t, "list"); code != 1 || !strings.Contains(errs, "no observation yet") {
		t.Fatalf("%d %s", code, errs)
	}
}

// Verifies: FR-042 (spec 010 AC-11: the LABELS column, JSON labels, and the two warnings; exit codes unchanged)
func TestToolsListLabels(t *testing.T) {
	f := newFixture(t)
	os.WriteFile(filepath.Join(f.dir, "config.yaml"), []byte("version: 1\nservers:\n  s:\n    labels:\n      tools: {a: [private_source], ghost: [egress_sink]}\n"), 0o600)
	f.observe(t, map[string]string{"a": toolA, "b": strings.Replace(toolA, `"a"`, `"b"`, 1)})
	code, out, errs := f.run(t, "list")
	if code != 3 {
		t.Errorf("exit code %d: labels must not change it", code)
	}
	if !strings.Contains(out, "LABELS") || !regexp.MustCompile(`(?m)^a .*private_source`).MatchString(out) || !regexp.MustCompile(`(?m)^b .*unlabeled`).MatchString(out) {
		t.Errorf("table:\n%s", out)
	}
	if !strings.Contains(errs, "taint.unlabeled: 1 tools have no labels and count as untrusted sources and egress sinks") || !strings.Contains(errs, "labels.unknown_item: ghost") {
		t.Errorf("warnings: %s", errs)
	}
	_, js, _ := f.run(t, "list", "--json")
	var listed struct{ Items []Row }
	json.Unmarshal([]byte(js), &listed)
	got := map[string][]string{}
	for _, r := range listed.Items {
		if r.Kind == "tool" {
			got[r.Name] = r.Labels
			if r.Unlabeled != (r.Name == "b") {
				t.Errorf("%s: unlabeled = %v", r.Name, r.Unlabeled)
			}
		}
	}
	if !reflect.DeepEqual(got, map[string][]string{"a": {"private_source"}, "b": {"egress_sink", "untrusted_source"}}) {
		t.Errorf("json labels %v", got)
	}
}

// observeKind records a listing of a prompt or template kind (key -> snapshot).
func (f *fixture) observeKind(t *testing.T, kind string, items map[string]string, dups ...string) {
	l := registry.Listing{Items: map[string]*registry.ObservedItem{}, Duplicate: map[string]bool{}}
	for n, snap := range items {
		l.Names = append(l.Names, n)
		l.Items[n] = &registry.ObservedItem{Fingerprint: fpOf(t, snap), Snapshot: json.RawMessage(snap), Findings: []registry.ObservedFinding{}}
	}
	for _, d := range dups {
		l.Duplicate[d] = true
	}
	if err := f.obs.Update(func(o *registry.Observed) error { o.ReplaceKind(kind, l, time.Unix(0, 0)); return nil }); err != nil {
		t.Fatal(err)
	}
}

const (
	promptS = `{"name":"summarize","description":"Sum up a note"}`
	tmplN   = `{"uriTemplate":"notes://{id}","name":"note"}`
	tmplRaw = `{"uriTemplate":"notes://{id}/raw","name":"raw"}`
)

// Verifies: FR-048 (spec 014 AC-9: prompt and template rows; diff, approve and
// reject with --prompt and --resource-template, with the fingerprint checks;
// approve --all covers every kind)
func TestToolsPromptsAndTemplates(t *testing.T) {
	f := newFixture(t)
	f.observe(t, map[string]string{"a": toolA})
	f.observeKind(t, registry.KindPrompt, map[string]string{"summarize": promptS, "twice": promptS}, "twice")
	f.observeKind(t, registry.KindResourceTemplate, map[string]string{"notes://{id}": tmplN, "notes://{id}/raw": tmplRaw})
	code, out, _ := f.run(t, "list", "--json")
	var listed struct{ Items []Row }
	json.Unmarshal([]byte(out), &listed)
	kinds := []string{}
	for _, r := range listed.Items {
		kinds = append(kinds, r.Kind+":"+r.Name+":"+r.State)
	}
	want := "command:(command):pending tool:a:pending prompt:summarize:pending prompt:twice:duplicate resource_template:notes://{id}:pending resource_template:notes://{id}/raw:pending metadata:(metadata):not-seen"
	if code != 3 || strings.Join(kinds, " ") != want {
		t.Fatalf("list: %d\n%s\nwant\n%s", code, strings.Join(kinds, " "), want)
	}
	_, out, _ = f.run(t, "diff", "--prompt", "summarize")
	if !strings.Contains(out, "== prompt summarize: pending") || !strings.Contains(out, "approve with: bulwark tools approve --server-id s --prompt summarize --fingerprint "+fpOf(t, promptS)) {
		t.Fatalf("diff --prompt:\n%s", out)
	}
	_, out, _ = f.run(t, "diff", "--resource-template", "notes://{id}")
	if !strings.Contains(out, "== resource_template notes://{id}: pending") || !strings.Contains(out, "--resource-template 'notes://{id}' --fingerprint") {
		t.Fatalf("diff --resource-template:\n%s", out)
	}
	if code, _, _ := f.run(t, "approve", "--prompt", "summarize", "--fingerprint", fpOf(t, tmplN)); code != 3 {
		t.Error("a fingerprint that isn't the prompt's is refused")
	}
	if code, _, _ := f.run(t, "approve", "--prompt", "twice", "--fingerprint", fpOf(t, promptS)); code != 3 {
		t.Error("a duplicated prompt can't be approved")
	}
	if code, _, _ := f.run(t, "approve", "--prompt", "summarize", "a", "--fingerprint", fpOf(t, promptS)); code != 2 {
		t.Error("two targets at once")
	}
	if code, out, errs := f.run(t, "approve", "--prompt", "summarize", "--fingerprint", fpOf(t, promptS)); code != 0 || !strings.Contains(out, "approved prompt summarize") {
		t.Fatalf("approve --prompt: %d %q %q", code, out, errs)
	}
	if code, out, _ := f.run(t, "reject", "--resource-template", "notes://{id}/raw"); code != 0 || !strings.Contains(out, "rejected resource template notes://{id}/raw") {
		t.Fatalf("reject: %d %q", code, out)
	}
	p, _ := f.pins.Load()
	if p.Prompts["summarize"].Status != "approved" || p.Prompts["summarize"].Fingerprint != fpOf(t, promptS) || p.ResourceTemplates["notes://{id}/raw"].Status != "rejected" || len(p.Tools) != 0 {
		t.Fatalf("store: %+v %+v", p.Prompts, p.ResourceTemplates)
	}
	b, _ := os.ReadFile(filepath.Join(f.dir, "audit", "s", "cli.jsonl"))
	if !strings.Contains(string(b), `"item":"prompt summarize"`) || !strings.Contains(string(b), `"item":"resource_template notes://{id}/raw"`) {
		t.Errorf("audit:\n%s", b)
	}

	// --all over a mixed file approves the pending tool and template, not the rejected one.
	_, out, _ = f.run(t, "list", "--json")
	file := filepath.Join(f.dir, "fps.json")
	os.WriteFile(file, []byte(out), 0o600)
	if code, out, errs := f.run(t, "approve", "--all", "--fingerprints", file); code != 0 || !strings.Contains(out, "approved 2 items") {
		t.Fatalf("--all: %d %q %q", code, out, errs)
	}
	p, _ = f.pins.Load()
	if p.Tools["a"].Status != "approved" || p.ResourceTemplates["notes://{id}"].Status != "approved" || p.ResourceTemplates["notes://{id}/raw"].Status != "rejected" {
		t.Fatalf("--all store: %+v %+v", p.Tools, p.ResourceTemplates)
	}
}

// Verifies: FR-048 (spec 014 AC-12: the README documents prompt and template
// pinning, the new flags, analyzed-only resources, the one-way upgrade and
// that everything is hidden in enforce until approved)
func TestReadmePromptPins(t *testing.T) {
	b, err := os.ReadFile("../../README.md")
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		"### Pinning prompts and resource templates",
		"--prompt summarize", "--resource-template 'notes://{id}'",
		"Concrete resources are analyzed only, not pinned",
		"The pin store upgrade is one-way", "v0.1 refuses a version 2 file",
		"a server in `enforce` has no approved prompts or templates",
		"| L-12 Prompt rug pull",
	} {
		if !strings.Contains(string(b), want) {
			t.Errorf("README lacks %q", want)
		}
	}
}
