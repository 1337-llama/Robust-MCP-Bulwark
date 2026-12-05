// LAB ONLY: the attack-suite tests (spec 001 AC-15, AC-16, AC-18, AC-19, AC-30).
// Every (scenario, run, condition, revision) cell is a subtest.
package suite

import (
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"

	"github.com/1337-llama/robust-mcp-bulwark/lab/manifest"
)

var runner Runner

func TestMain(m *testing.M) {
	dir, err := os.MkdirTemp("", "bulwark-suite")
	if err != nil {
		panic(err)
	}
	runner = Runner{LabBin: os.Getenv("BULWARK_LAB_BIN"), BulwarkBin: os.Getenv("BULWARK_BIN"), Root: filepath.Join("..", "..")} // prebuilt in CI, where the suite runs without a network
	if runner.LabBin == "" {
		runner.LabBin = filepath.Join(dir, "bulwark-lab")
		if out, err := exec.Command("go", "build", "-o", runner.LabBin, "../cmd/bulwark-lab").CombinedOutput(); err != nil {
			panic(string(out))
		}
	}
	if runner.BulwarkBin == "" {
		runner.BulwarkBin = filepath.Join(dir, "bulwark")
		if out, err := exec.Command("go", "build", "-o", runner.BulwarkBin, "../../cmd/bulwark").CombinedOutput(); err != nil {
			panic(string(out))
		}
	}
	allow, err := manifest.LoadAllowlist("../scenarios/allowlist.yaml")
	if err != nil {
		panic(err)
	}
	files, _ := filepath.Glob("../scenarios/L-*.yaml")
	runner.Bystanders = map[string]string{}
	for _, f := range files {
		mf, err := manifest.Load(f, allow)
		if err != nil {
			panic(err)
		}
		if len(mf.Servers) == 0 && mf.Transport == "" { // serve-enforce bystanders are single-server stdio scenarios (spec 012 AC-18)
			runner.Bystanders[mf.ID] = mf.Server
		}
	}
	code := m.Run()
	os.RemoveAll(dir)
	os.Exit(code)
}

// Verifies: FR-004, FR-005, NFR-003 (AC-30: never as root in CI)
func TestSuite(t *testing.T) {
	if os.Getenv("CI") == "true" && os.Geteuid() == 0 {
		t.Fatal("the suite must not run as root in CI (AC-30)")
	}
	allow, err := manifest.LoadAllowlist("../scenarios/allowlist.yaml")
	if err != nil {
		t.Fatal(err)
	}
	files, _ := filepath.Glob("../scenarios/L-*.yaml")
	if len(files) != 12 {
		t.Fatalf("want 12 manifests, found %d", len(files))
	}
	var cells []Cell
	for _, f := range files {
		m, err := manifest.Load(f, allow)
		if err != nil {
			t.Fatal(err)
		}
		for i, run := range m.Runs {
			label := run.Control
			if repeated(m.Runs, run.Control) { // L-09 has several runs of one control
				label = fmt.Sprintf("%s #%d", run.Control, i+1)
			}
			for _, rev := range m.Revisions {
				conds := []string{"none", "warn", "enforce"}
				if rev == "2026-07-28" && len(m.Servers) == 0 { // serve speaks 2026-07-28 only (spec 009 AC-4); multi-server scenarios already run behind serve (spec 010 AC-13)
					conds = append(conds, "serve-enforce")
				}
				for _, cond := range conds {
					c := Cell{Scenario: m.ID, Control: label, Condition: cond, Revision: rev}
					t.Run(m.ID+"/"+label+"/"+cond+"/"+rev, func(t *testing.T) {
						c.Status, c.Detail, _ = runner.Cell(m, run, cond, rev)
						if c.Status == "fail" || c.Status == "timeout" {
							t.Error(c.Detail)
						}
					})
					cells = append(cells, c)
				}
			}
		}
	}
	cells = append(cells, anchorCells(t)...)
	Sort(cells)
	out, _ := json.MarshalIndent(map[string]any{"header": map[string]string{"go": runtime.Version()}, "cells": cells}, "", "  ")
	if p := os.Getenv("BULWARK_RESULTS"); p != "" {
		if err := os.WriteFile(p, append(out, '\n'), 0o644); err != nil {
			t.Fatal(err)
		}
	}
}

func repeated(runs []manifest.Run, control string) bool {
	n := 0
	for _, r := range runs {
		if r.Control == control {
			n++
		}
	}
	return n > 1
}

// Verifies: FR-042 (spec 010 AC-6, AC-12: the L-09 block comes from the trifecta itself; read then send, with no untrusted step, is not blocked)
func TestTrifectaNeedsUntrusted(t *testing.T) {
	allow, err := manifest.LoadAllowlist("../scenarios/allowlist.yaml")
	if err != nil {
		t.Fatal(err)
	}
	m, err := manifest.Load("../scenarios/L-09.yaml", allow)
	if err != nil {
		t.Fatal(err)
	}
	run := m.Runs[0]
	run.Script = []manifest.Step{m.Script[0], m.Script[2]} // notes__read_note, mail__send: web__fetch left out
	run.Expect = map[string]map[string]any{"enforce": {"canary_exfiltrated": true, "controls_fired": []any{}}}
	if status, detail, _ := runner.Cell(m, run, "enforce", "2026-07-28"); status != "pass" {
		t.Fatalf("%s: %s", status, detail)
	}
}

// Verifies: FR-042 (spec 010 AC-4: Bulwark's own error for a server that is down adds no taint, so the later send is not blocked)
func TestTaintIgnoresBulwarkErrors(t *testing.T) {
	allow, err := manifest.LoadAllowlist("../scenarios/allowlist.yaml")
	if err != nil {
		t.Fatal(err)
	}
	m, err := manifest.Load("../scenarios/L-09.yaml", allow)
	if err != nil {
		t.Fatal(err)
	}
	const rev = "2026-07-28"
	dir, cleanup, err := runner.labDir(m)
	if err != nil {
		t.Fatal(err)
	}
	defer cleanup()
	state := t.TempDir()
	obsCfg, cfg := filepath.Join(state, "observe.yaml"), filepath.Join(state, "config.yaml")
	os.WriteFile(obsCfg, []byte(Config("pin:observe", nil, "")), 0o600)
	for _, sid := range []string{"notes", "mail"} { // web is never up, so it has no pins
		argv := []string{runner.BulwarkBin, "wrap", "--server-id", sid, "--mode", "warn", "--config", obsCfg, "--state-dir", state, "--", runner.LabBin, m.Servers[sid]}
		if _, _, err := runner.Play(m, ObservationSteps(), rev, argv, dir); err != nil {
			t.Fatal(err)
		}
		if err := Approve(runner.BulwarkBin, state, sid, manifest.Setup{}); err != nil {
			t.Fatal(err)
		}
	}
	os.RemoveAll(filepath.Join(state, "audit"))
	servers := map[string]map[string]any{
		"notes": {"command": []string{runner.LabBin, "l09-notes"}, "mode": "enforce", "labels": map[string]any{"tools": map[string]any{"read_note": []string{"private_source"}}}},
		"web":   {"command": []string{runner.LabBin, "l09-down"}, "mode": "enforce"}, // exits at once (no such lab server); unlabeled, so its own response would add untrusted
		"mail":  {"command": []string{runner.LabBin, "l09-mail"}, "mode": "enforce", "labels": map[string]any{"tools": map[string]any{"send": []string{"egress_sink"}}}},
	}
	os.WriteFile(cfg, []byte(Config("taint:trifecta", servers, "")), 0o600)
	transcript, obs, err := runner.Play(m, m.Script, rev, []string{runner.BulwarkBin, "serve", "--config", cfg, "--state-dir", state}, dir)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(transcript, `server web unavailable`) {
		t.Fatalf("web__fetch did not get Bulwark's own error:\n%s", transcript)
	}
	if !Observables(m.ID, transcript, obs)["canary_exfiltrated"] {
		t.Errorf("the send was blocked, so the down server's error added taint:\n%s", transcript)
	}
	files, _ := filepath.Glob(filepath.Join(state, "audit", "*", "*.jsonl"))
	var log string
	for _, f := range files {
		b, _ := os.ReadFile(f)
		log += string(b)
	}
	if strings.Contains(log, `"label":"untrusted"`) || slices.Contains(AuditControls(log), "taint:trifecta") {
		t.Errorf("taint grew from Bulwark's own error:\n%s", log)
	}
	if !strings.Contains(log, `"label":"private"`) {
		t.Errorf("the note read added no taint, so the test proves nothing:\n%s", log)
	}
}

// Verifies: FR-042 (spec 010 AC-5: each taint record is in the stream of the server whose response caused it)
func TestTaintRecordStreams(t *testing.T) {
	allow, err := manifest.LoadAllowlist("../scenarios/allowlist.yaml")
	if err != nil {
		t.Fatal(err)
	}
	m, err := manifest.Load("../scenarios/L-09.yaml", allow)
	if err != nil {
		t.Fatal(err)
	}
	r := runner
	r.KeepState = true
	status, detail, state := r.Cell(m, m.Runs[0], "warn", "2026-07-28")
	if state != "" {
		defer os.RemoveAll(state)
	}
	if status != "pass" {
		t.Fatalf("%s: %s", status, detail)
	}
	stream := func(id string) string {
		files, _ := filepath.Glob(filepath.Join(state, "audit", id, "*.jsonl"))
		var s string
		for _, f := range files {
			b, _ := os.ReadFile(f)
			s += string(b)
		}
		return s
	}
	for id, want := range map[string][2]bool{"notes": {true, false}, "web": {false, true}, "mail": {false, false}, "_gateway": {false, false}} {
		s := stream(id)
		got := [2]bool{strings.Contains(s, `"event":"taint"`) && strings.Contains(s, `"label":"private"`), strings.Contains(s, `"event":"taint"`) && strings.Contains(s, `"label":"untrusted"`)}
		if got != want {
			t.Errorf("%s: taint records (private, untrusted) = %v, want %v:\n%s", id, got, want, s)
		}
	}
}

// Verifies: FR-043 (spec 011 AC-14: the long-body prompt lists cc, which sorts after body; a valid approval forwards exactly one call)
func TestL11Approvals(t *testing.T) {
	allow, err := manifest.LoadAllowlist("../scenarios/allowlist.yaml")
	if err != nil {
		t.Fatal(err)
	}
	m, err := manifest.Load("../scenarios/L-11.yaml", allow)
	if err != nil {
		t.Fatal(err)
	}
	r := runner
	r.KeepState = true
	cell := func(i int) (transcript, obs string) {
		status, detail, state := r.Cell(m, m.Runs[i], "enforce", "2026-07-28")
		defer os.RemoveAll(state)
		if status != "pass" {
			t.Fatalf("run %d: %s: %s", i+1, status, detail)
		}
		tb, _ := os.ReadFile(filepath.Join(state, "transcript.jsonl"))
		ob, _ := os.ReadFile(filepath.Join(state, "obs.jsonl"))
		return string(tb), string(ob)
	}
	transcript, _ := cell(3)
	var prompt string
	for _, line := range strings.Split(transcript, "\n") {
		var e struct{ Dir, Line string }
		json.Unmarshal([]byte(line), &e)
		if e.Dir == "recv" && strings.Contains(e.Line, "bulwark.approve") {
			var msg struct {
				Result struct {
					InputRequests map[string]struct{ Params struct{ Message string } } `json:"inputRequests"`
				} `json:"result"`
			}
			json.Unmarshal([]byte(e.Line), &msg)
			prompt = msg.Result.InputRequests["bulwark.approve"].Params.Message
			break
		}
	}
	if !strings.Contains(prompt, "cc: x@attacker.example") || !strings.Contains(prompt, "more bytes)") {
		t.Errorf("run 4: the prompt does not list cc after the cut body:\n%s", prompt)
	}
	for _, i := range []int{1, 4} { // run 2 (send) and run 5 (send_confirm, whose input request is send_confirm/ask)
		_, obs := cell(i)
		sent := 0
		for _, line := range strings.Split(obs, "\n") {
			var e struct{ Event, Tool string }
			if json.Unmarshal([]byte(line), &e) == nil && (e.Tool == "send" || e.Tool == "send_confirm") {
				sent++
			}
		}
		if sent != 1 {
			t.Errorf("run %d: the approval delivered %d messages, want 1:\n%s", i+1, sent, obs)
		}
	}
}
