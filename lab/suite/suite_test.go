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
		if len(mf.Servers) == 0 { // serve-enforce bystanders are single-server scenarios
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
	if len(files) != 9 {
		t.Fatalf("want 9 manifests, found %d", len(files))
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
