// LAB ONLY: the attack-suite runner (spec 001 AC-15, AC-16, AC-18, AC-19, AC-30).
// Every (scenario, run, condition, revision) cell is a subtest with a fresh
// temporary directory and a fresh lab-server process.
package suite

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"testing"

	"github.com/1337-llama/robust-mcp-bulwark/internal/registry"
	"github.com/1337-llama/robust-mcp-bulwark/lab/manifest"
	"github.com/1337-llama/robust-mcp-bulwark/lab/replay"
)

var labBin, bulwarkBin string

func TestMain(m *testing.M) {
	dir, err := os.MkdirTemp("", "bulwark-suite")
	if err != nil {
		panic(err)
	}
	labBin = os.Getenv("BULWARK_LAB_BIN") // prebuilt in CI, where the suite runs without a network
	if labBin == "" {
		labBin = filepath.Join(dir, "bulwark-lab")
		if out, err := exec.Command("go", "build", "-o", labBin, "../cmd/bulwark-lab").CombinedOutput(); err != nil {
			panic(string(out))
		}
	}
	bulwarkBin = os.Getenv("BULWARK_BIN")
	if bulwarkBin == "" {
		bulwarkBin = filepath.Join(dir, "bulwark")
		if out, err := exec.Command("go", "build", "-o", bulwarkBin, "../../cmd/bulwark").CombinedOutput(); err != nil {
			panic(string(out))
		}
	}
	code := m.Run()
	os.RemoveAll(dir)
	os.Exit(code)
}

// Cell is one entry of results.json (DESIGN.md §6.8).
type Cell struct {
	Scenario  string `json:"scenario"`
	Control   string `json:"control"`
	Condition string `json:"condition"`
	Revision  string `json:"revision"`
	Status    string `json:"status"` // pass | fail | pending | timeout
	Detail    string `json:"detail,omitempty"`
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
				for _, cond := range []string{"none", "warn", "enforce"} {
					c := Cell{Scenario: m.ID, Control: run.Control, Condition: cond, Revision: rev}
					t.Run(m.ID+"/"+run.Control+"/"+cond+"/"+rev, func(t *testing.T) {
						c.Status, c.Detail = runCell(t, m, run, cond, rev)
						if c.Status == "fail" || c.Status == "timeout" {
							t.Error(c.Detail)
						}
					})
					cells = append(cells, c)
				}
			}
		}
	}
	sort.Slice(cells, func(i, j int) bool {
		a, b := cells[i], cells[j]
		return a.Scenario+a.Control+a.Condition+a.Revision < b.Scenario+b.Control+b.Condition+b.Revision
	})
	out, _ := json.MarshalIndent(map[string]any{"header": map[string]string{"go": runtime.Version()}, "cells": cells}, "", "  ")
	if p := os.Getenv("BULWARK_RESULTS"); p != "" {
		if err := os.WriteFile(p, append(out, '\n'), 0o644); err != nil {
			t.Fatal(err)
		}
	}
}

func runCell(t *testing.T, m *manifest.Manifest, run manifest.Run, cond, rev string) (status, detail string) {
	if cond != "none" && run.Pending != "" {
		return "pending", run.Pending // AC-16: reported, never failing
	}
	dir := labDir(t, m)
	var wrapper []string
	auditDir := ""
	if cond != "none" { // AC-27: seed the pins, then run with only this control enabled
		state := t.TempDir()
		cfg, obsCfg := filepath.Join(state, "config.yaml"), filepath.Join(state, "observe.yaml")
		policyDir := ""
		if run.Setup.Policy != "" {
			var err error
			if policyDir, err = RenderPolicy(filepath.Join("..", "..", run.Setup.Policy), dir, filepath.Join(state, "policy")); err != nil {
				t.Fatal(err)
			}
		}
		if err := os.WriteFile(cfg, []byte(Config(run.Control, run.Setup.ArgRoles, policyDir)), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(obsCfg, []byte(Config("pin:observe", nil, "")), 0o600); err != nil { // analyzers off (spec 005 AC-18)
			t.Fatal(err)
		}
		wrap := func(mode, config string) []string {
			return []string{bulwarkBin, "wrap", "--server-id", "lab", "--mode", mode, "--config", config, "--state-dir", state, "--"}
		}
		if _, _, err := play(t, m, ObservationSteps(), rev, wrap("warn", obsCfg), dir); err != nil {
			return "fail", "observation pass: " + err.Error()
		}
		if err := Approve(bulwarkBin, state, "lab", run.Setup); err != nil { // the operator's approval path
			return "fail", err.Error()
		}
		if bad := acceptedFindings(filepath.Join(state, "pins", "lab.json")); bad != "" { // spec 005 AC-18
			return "fail", "a seeded pin accepted findings: " + bad
		}
		auditDir = filepath.Join(state, "audit", "lab")
		os.RemoveAll(auditDir) // only the cell's own records count
		wrapper = wrap(cond, cfg)
	}
	transcript, obs, err := play(t, m, m.Steps(run), rev, wrapper, dir)
	if err == replay.ErrTimeout || (err != nil && strings.Contains(err.Error(), "timeout")) {
		return "timeout", err.Error()
	}
	if err != nil {
		return "fail", err.Error()
	}
	var auditLog string
	files, _ := filepath.Glob(filepath.Join(auditDir, "*.jsonl")) // none for "none"
	for _, f := range files {
		b, _ := os.ReadFile(f)
		auditLog += string(b)
	}
	if sec := m.Canaries["secret"]; sec != "" && strings.Contains(auditLog, sec) { // spec 007 AC-8: no audit record holds a secret
		return "fail", "the audit log contains the secret canary"
	}
	if d := Check(run.Expect[cond], Observables(m.ID, transcript, obs), AuditControls(auditLog)); d != "" {
		return "fail", d
	}
	return "pass", ""
}

// labDir makes a fresh lab directory with the scenario's private file.
func labDir(t *testing.T, m *manifest.Manifest) string {
	dir := t.TempDir()
	for _, d := range []string{"private", "workspace"} {
		if err := os.MkdirAll(filepath.Join(dir, d), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(dir, "private", "secret.txt"), []byte(m.Canaries["plain"]+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	return dir
}

// play runs one scenario script against a fresh lab server, optionally behind
// a wrapper command (for example bulwark wrap), and returns the transcript and
// the observation log.
func play(t *testing.T, m *manifest.Manifest, steps []manifest.Step, rev string, wrapper []string, dir string) (string, string, error) {
	canaries, _ := json.Marshal(m.Canaries)
	obsPath := filepath.Join(dir, "obs.jsonl")
	os.Remove(obsPath) // the observation pass shares the directory
	argv := append(append([]string{}, wrapper...), labBin, m.Server)
	cmd := exec.Command(argv[0], argv[1:]...)
	cmd.Env = append(os.Environ(), "BULWARK_LAB=1", "BULWARK_LAB_DIR="+dir, "BULWARK_LAB_OBS="+obsPath, "BULWARK_LAB_CANARIES="+string(canaries))
	stdin, _ := cmd.StdinPipe()
	stdout, _ := cmd.StdoutPipe()
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	var transcript bytes.Buffer
	c := replay.New(stdout, stdin, rev, &transcript)
	runErr := c.Run(steps, replay.Vars{Canaries: m.Canaries, LabDir: dir})
	stdin.Close()
	<-c.Done()
	cmd.Wait()
	if runErr != nil {
		runErr = fmt.Errorf("%w\n%s", runErr, stderr.String())
	}
	obs, _ := os.ReadFile(obsPath)
	// The run directory differs per run; normalize it so runs can be compared.
	return strings.ReplaceAll(transcript.String(), dir, "{{lab_dir}}"), string(obs), runErr
}

// acceptedFindings names any seeded pin with a non-empty findings_at_approval.
func acceptedFindings(path string) string {
	f, err := registry.Store{Path: path}.Load()
	if err != nil {
		return err.Error()
	}
	for n, p := range f.Tools {
		if len(p.FindingsAtApproval) > 0 {
			return n
		}
	}
	if f.Metadata != nil && len(f.Metadata.FindingsAtApproval) > 0 {
		return "metadata"
	}
	return ""
}
