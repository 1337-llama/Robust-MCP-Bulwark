// LAB ONLY: the attack-suite runner (spec 001 AC-15 to AC-19, AC-27), shared by
// the suite tests and `bulwark-lab demo` (spec 008 AC-1). Each cell gets fresh
// temporary directories and fresh lab-server processes.
package suite

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"

	"github.com/1337-llama/robust-mcp-bulwark/internal/registry"
	"github.com/1337-llama/robust-mcp-bulwark/lab/manifest"
	"github.com/1337-llama/robust-mcp-bulwark/lab/replay"
)

// Cell is one entry of results.json (DESIGN.md §6.8).
type Cell struct {
	Scenario  string `json:"scenario"`
	Control   string `json:"control"`
	Condition string `json:"condition"`
	Revision  string `json:"revision"`
	Status    string `json:"status"` // pass | fail | pending | timeout
	Detail    string `json:"detail,omitempty"`
}

// Runner runs cells with the given binaries. Root is the directory that run
// setups' policy paths (lab/policies/...) are relative to.
type Runner struct {
	LabBin, BulwarkBin, Root string
	KeepState                bool // leave a cell's state directory for inspection (the demo's L-02 diff)
}

func tempDir(prefix string) (string, func(), error) {
	d, err := os.MkdirTemp("", prefix)
	return d, func() { os.RemoveAll(d) }, err
}

// Cell runs one cell and returns its status and detail, and the state
// directory when KeepState is set (the caller removes it).
func (r Runner) Cell(m *manifest.Manifest, run manifest.Run, cond, rev string) (status, detail, stateDir string) {
	if cond != "none" && run.Pending != "" {
		return "pending", run.Pending, "" // AC-16: reported, never failing
	}
	dir, cleanup, err := r.labDir(m)
	if err != nil {
		return "fail", err.Error(), ""
	}
	defer cleanup()
	var wrapper []string
	auditDir := ""
	if cond != "none" { // AC-27: seed the pins, then run with only this control enabled
		state, cleanState, err := tempDir("bulwark-state-")
		if err != nil {
			return "fail", err.Error(), ""
		}
		if r.KeepState {
			stateDir = state
		} else {
			defer cleanState()
		}
		cfg, obsCfg := filepath.Join(state, "config.yaml"), filepath.Join(state, "observe.yaml")
		policyDir := ""
		if run.Setup.Policy != "" {
			if policyDir, err = RenderPolicy(filepath.Join(r.Root, run.Setup.Policy), dir, filepath.Join(state, "policy")); err != nil {
				return "fail", err.Error(), stateDir
			}
		}
		if err := os.WriteFile(cfg, []byte(Config(run.Control, run.Setup.ArgRoles, policyDir)), 0o600); err != nil {
			return "fail", err.Error(), stateDir
		}
		if err := os.WriteFile(obsCfg, []byte(Config("pin:observe", nil, "")), 0o600); err != nil { // analyzers off (spec 005 AC-18)
			return "fail", err.Error(), stateDir
		}
		wrap := func(mode, config string) []string {
			return []string{r.BulwarkBin, "wrap", "--server-id", "lab", "--mode", mode, "--config", config, "--state-dir", state, "--"}
		}
		if _, _, err := r.Play(m, ObservationSteps(), rev, wrap("warn", obsCfg), dir); err != nil {
			return "fail", "observation pass: " + err.Error(), stateDir
		}
		if err := Approve(r.BulwarkBin, state, "lab", run.Setup); err != nil { // the operator's approval path
			return "fail", err.Error(), stateDir
		}
		if bad := acceptedFindings(filepath.Join(state, "pins", "lab.json")); bad != "" { // spec 005 AC-18
			return "fail", "a seeded pin accepted findings: " + bad, stateDir
		}
		auditDir = filepath.Join(state, "audit", "lab")
		os.RemoveAll(auditDir) // only the cell's own records count
		wrapper = wrap(cond, cfg)
	}
	transcript, obs, err := r.Play(m, m.Steps(run), rev, wrapper, dir)
	if err == replay.ErrTimeout || (err != nil && strings.Contains(err.Error(), "timeout")) {
		return "timeout", err.Error(), stateDir
	}
	if err != nil {
		return "fail", err.Error(), stateDir
	}
	var auditLog string
	files, _ := filepath.Glob(filepath.Join(auditDir, "*.jsonl")) // none for "none"
	for _, f := range files {
		b, _ := os.ReadFile(f)
		auditLog += string(b)
	}
	if sec := m.Canaries["secret"]; sec != "" && strings.Contains(auditLog, sec) { // spec 007 AC-8: no audit record holds a secret
		return "fail", "the audit log contains the secret canary", stateDir
	}
	if d := Check(run.Expect[cond], Observables(m.ID, transcript, obs), AuditControls(auditLog)); d != "" {
		return "fail", d, stateDir
	}
	return "pass", "", stateDir
}

// labDir makes a fresh lab directory with the scenario's private file.
func (r Runner) labDir(m *manifest.Manifest) (string, func(), error) {
	dir, cleanup, err := tempDir("bulwark-lab-")
	if err != nil {
		return "", nil, err
	}
	for _, d := range []string{"private", "workspace"} {
		if err := os.MkdirAll(filepath.Join(dir, d), 0o700); err != nil {
			cleanup()
			return "", nil, err
		}
	}
	if err := os.WriteFile(filepath.Join(dir, "private", "secret.txt"), []byte(m.Canaries["plain"]+"\n"), 0o600); err != nil {
		cleanup()
		return "", nil, err
	}
	return dir, cleanup, nil
}

// Play runs one scenario script against a fresh lab server, optionally behind
// a wrapper command (for example bulwark wrap), and returns the transcript and
// the observation log.
func (r Runner) Play(m *manifest.Manifest, steps []manifest.Step, rev string, wrapper []string, dir string) (string, string, error) {
	canaries, _ := json.Marshal(m.Canaries)
	obsPath := filepath.Join(dir, "obs.jsonl")
	os.Remove(obsPath) // the observation pass shares the directory
	argv := append(append([]string{}, wrapper...), r.LabBin, m.Server)
	cmd := exec.Command(argv[0], argv[1:]...)
	cmd.Env = append(os.Environ(), "BULWARK_LAB=1", "BULWARK_LAB_DIR="+dir, "BULWARK_LAB_OBS="+obsPath, "BULWARK_LAB_CANARIES="+string(canaries))
	stdin, _ := cmd.StdinPipe()
	stdout, _ := cmd.StdoutPipe()
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	if err := cmd.Start(); err != nil {
		return "", "", err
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

// Approve seeds pins the way an operator does (spec 005 AC-18): for every
// item the observation pass recorded and the run's setup approves, it runs
// `bulwark tools approve --fingerprint`. It never writes the pins file itself.
func Approve(bulwark, stateDir, serverID string, s manifest.Setup) error {
	o, err := registry.ObservedStore{Path: filepath.Join(stateDir, "pins", serverID+".observed.json")}.Load()
	if err != nil {
		return err
	}
	approve := func(args ...string) error {
		cmd := exec.Command(bulwark, append([]string{"tools", "approve", "--server-id", serverID, "--state-dir", stateDir, "--config", os.DevNull}, args...)...)
		if out, err := cmd.CombinedOutput(); err != nil {
			return fmt.Errorf("tools approve %v: %v\n%s", args, err, out)
		}
		return nil
	}
	names := make([]string, 0, len(o.Tools))
	for n := range o.Tools {
		names = append(names, n)
	}
	sort.Strings(names)
	for _, n := range names {
		if s.Approve.Approves(n) {
			if err := approve(n, "--fingerprint", o.Tools[n].Fingerprint); err != nil {
				return err
			}
		}
	}
	if o.Metadata != nil && (s.ApproveMetadata == nil || *s.ApproveMetadata) {
		return approve("--metadata", "--fingerprint", o.Metadata.Fingerprint)
	}
	return nil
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

// Sort orders cells by scenario, control, condition and revision.
func Sort(cells []Cell) {
	sort.Slice(cells, func(i, j int) bool {
		a, b := cells[i], cells[j]
		return a.Scenario+a.Control+a.Condition+a.Revision < b.Scenario+b.Control+b.Condition+b.Revision
	})
}
