// LAB ONLY: the attack-suite tests (spec 001 AC-15, AC-16, AC-18, AC-19, AC-30).
// Every (scenario, run, condition, revision) cell is a subtest.
package suite

import (
	"encoding/json"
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
		runner.Bystanders[mf.ID] = mf.Server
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
	if len(files) != 8 {
		t.Fatalf("want 8 manifests, found %d", len(files))
	}
	var cells []Cell
	for _, f := range files {
		m, err := manifest.Load(f, allow)
		if err != nil {
			t.Fatal(err)
		}
		for _, run := range m.Runs {
			for _, rev := range m.Revisions {
				conds := []string{"none", "warn", "enforce"}
				if rev == "2026-07-28" { // serve speaks 2026-07-28 only (spec 009 AC-4)
					conds = append(conds, "serve-enforce")
				}
				for _, cond := range conds {
					c := Cell{Scenario: m.ID, Control: run.Control, Condition: cond, Revision: rev}
					t.Run(m.ID+"/"+run.Control+"/"+cond+"/"+rev, func(t *testing.T) {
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
