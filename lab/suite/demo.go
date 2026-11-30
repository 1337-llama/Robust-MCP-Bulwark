// LAB ONLY: the one-command demo (spec 008 AC-1, AC-2): every scenario without
// and with Bulwark, then the rug pull's quarantined tool.
package suite

import (
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"

	"github.com/1337-llama/robust-mcp-bulwark/lab/manifest"
)

// Demo runs L-01 to L-08 under none and enforce, prints the results table and
// the L-02 tools diff, and returns the cells (for the AC-3 comparison).
func (r Runner) Demo(w io.Writer, scenarioDir string) ([]Cell, error) {
	allow, err := manifest.LoadAllowlist(filepath.Join(scenarioDir, "allowlist.yaml"))
	if err != nil {
		return nil, err
	}
	all, _ := filepath.Glob(filepath.Join(scenarioDir, "L-*.yaml"))
	sort.Strings(all)
	var files []string
	for _, f := range all { // the v0.1 demo: single-server scenarios only (L-09 runs in the suite)
		m, err := manifest.Load(f, allow)
		if err != nil {
			return nil, err
		}
		if len(m.Servers) == 0 {
			files = append(files, f)
		}
	}
	if len(files) != 8 {
		return nil, fmt.Errorf("want 8 single-server manifests in %s, found %d", scenarioDir, len(files))
	}
	fmt.Fprintln(w, "LAB ONLY: these are intentionally malicious, harmless test servers. Everything runs locally; nothing leaves this machine.")
	fmt.Fprintln(w, "[LAB] Running 8 attacks twice: directly (the attack must work) and through MCP Bulwark in enforce mode (it must be blocked).")
	fmt.Fprintln(w)
	fmt.Fprintln(w, "| Scenario | Without Bulwark | With Bulwark |\n|---|---|---|")
	var cells []Cell
	for _, f := range files {
		m, err := manifest.Load(f, allow)
		if err != nil {
			return nil, err
		}
		without, with := "attack worked", ""
		var controls []string
		for _, run := range m.Runs {
			for _, rev := range m.Revisions {
				for _, cond := range []string{"none", "enforce"} {
					c := Cell{Scenario: m.ID, Control: run.Control, Condition: cond, Revision: rev}
					c.Status, c.Detail, _ = r.Cell(m, run, cond, rev)
					cells = append(cells, c)
					if c.Status != "pass" && cond == "none" {
						without = "unexpected: " + c.Status
					}
					if c.Status != "pass" && cond == "enforce" {
						with = "unexpected: " + c.Status + " (" + c.Detail + ")"
					}
				}
			}
			controls = append(controls, "`"+run.Control+"`")
		}
		if with == "" {
			with = "blocked: " + strings.Join(controls, ", ")
		}
		fmt.Fprintf(w, "| %s %s | %s | %s |\n", m.ID, m.Title, without, with)
	}
	Sort(cells)
	return cells, r.rugPull(w, scenarioDir, allow)
}

// rugPull shows the tool Bulwark quarantined in L-02 (spec 008 AC-2).
func (r Runner) rugPull(w io.Writer, scenarioDir string, allow *manifest.Allowlist) error {
	m, err := manifest.Load(filepath.Join(scenarioDir, "L-02.yaml"), allow)
	if err != nil {
		return err
	}
	r.KeepState = true
	status, detail, state := r.Cell(m, m.Runs[0], "enforce", m.Revisions[0])
	if state != "" {
		defer os.RemoveAll(state)
	}
	if status != "pass" {
		return fmt.Errorf("L-02 enforce: %s %s", status, detail)
	}
	fmt.Fprintln(w, "\n[LAB] L-02, the rug pull: the server changed get_forecast after it was approved. Bulwark hid it; this is what an operator reviews:")
	fmt.Fprintln(w)
	cmd := exec.Command(r.BulwarkBin, "tools", "diff", "--server-id", "lab", "--state-dir", state, "--config", os.DevNull, "get_forecast")
	cmd.Stdout, cmd.Stderr = w, w
	return cmd.Run()
}
