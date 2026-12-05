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
	"sync/atomic"
	"time"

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
	// Bystanders maps each scenario ID to its lab server name. A serve-enforce
	// cell runs every other one alongside in warn mode (spec 009 AC-18).
	Bystanders map[string]string
}

// guarded are the requests no bystander may receive (spec 009 AC-18).
var guarded = map[string]bool{"tools/call": true, "prompts/get": true, "resources/read": true}

var dirs atomic.Int64

// tempDir makes a fresh directory whose name always has the same length, so
// paths in two runs' arguments and excerpts have the same size (spec 009 AC-2).
// The lab uses no randomness (spec 001 AC-9): the name is the PID and a counter.
func tempDir(prefix string) (string, func(), error) {
	for {
		d := filepath.Join(os.TempDir(), fmt.Sprintf("%s%010d-%08d", prefix, os.Getpid(), dirs.Add(1)))
		err := os.Mkdir(d, 0o700)
		if !os.IsExist(err) {
			return d, func() { os.RemoveAll(d) }, err
		}
	}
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
	// serve-enforce (spec 009 AC-18) runs the server as ID <scenario> in
	// enforce mode behind bulwark serve, with tool names prefixed.
	mode, id, steps := cond, "lab", m.Steps(run)
	serve := cond == "serve-enforce"
	if serve && len(r.Bystanders) < 2 { // without bystanders the check would pass vacuously
		return "fail", "serve-enforce needs the other scenarios as bystanders", ""
	}
	if serve {
		mode, id, steps = "enforce", m.ID, Prefixed(steps, m.ID)
	}
	httpURL := ""
	if m.Transport == "http" { // spec 012 AC-18: one server process, so one URL, for the observation pass and the cell
		u, stop, err := r.httpServer(m, dir)
		if err != nil {
			return "fail", err.Error(), ""
		}
		defer stop()
		httpURL = u
		if cond != "none" { // behind serve: wrap is stdio only
			id, steps = m.ID, Prefixed(m.Steps(run), m.ID)
		}
	}
	multi := len(m.Servers) > 0 // several servers behind bulwark serve (spec 010 AC-13)
	if multi && serve {
		return "fail", "serve-enforce is for single-server scenarios", ""
	}
	argv := r.lab(m)
	if multi {
		argv = r.mux(m)
	}
	if httpURL != "" {
		argv = []string{r.LabBin, "bridge", httpURL} // none: no checks
	}
	auditDir, auditGlob := "", ""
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
		entry := map[string]any{}
		if len(run.Setup.ArgRoles) > 0 { // a run's roles go into its configuration (decision 39)
			entry["arg_roles"] = run.Setup.ArgRoles
		}
		if serve {
			entry["command"], entry["mode"] = r.lab(m), mode
		}
		if httpURL != "" {
			delete(entry, "command")
			entry["url"], entry["mode"] = httpURL, mode
		}
		servers := map[string]map[string]any{id: entry}
		if serve {
			for bid, srv := range r.Bystanders {
				if bid != m.ID {
					servers[bid] = map[string]any{"command": []string{r.LabBin, srv}, "mode": "warn"}
				}
			}
		}
		if err := os.WriteFile(cfg, []byte(Config(run.Control, servers, policyDir)), 0o600); err != nil {
			return "fail", err.Error(), stateDir
		}
		if err := os.WriteFile(obsCfg, []byte(Config("pin:observe", nil, "")), 0o600); err != nil { // analyzers off (spec 005 AC-18)
			return "fail", err.Error(), stateDir
		}
		wrap := func(id, mode, config string, lab []string) []string {
			return append([]string{r.BulwarkBin, "wrap", "--server-id", id, "--mode", mode, "--config", config, "--state-dir", state, "--"}, lab...)
		}
		seeded := map[string][]string{id: r.lab(m)}
		if multi {
			seeded = map[string][]string{}
			for sid, srv := range m.Servers {
				seeded[sid] = []string{r.LabBin, srv}
				servers[sid] = map[string]any{"command": seeded[sid], "mode": mode, "labels": run.Setup.Labels[sid]}
			}
			delete(servers, id)
			if err := os.WriteFile(cfg, []byte(Config(run.Control, servers, policyDir)), 0o600); err != nil {
				return "fail", err.Error(), stateDir
			}
		}
		observe := func(sid string) []string { return wrap(sid, "warn", obsCfg, seeded[sid]) }
		if httpURL != "" { // observed through serve, at the same URL as the cell
			if err := os.WriteFile(obsCfg, []byte(Config("pin:observe", map[string]map[string]any{id: {"url": httpURL, "mode": "warn"}}, "")), 0o600); err != nil {
				return "fail", err.Error(), stateDir
			}
			observe = func(string) []string {
				return []string{r.BulwarkBin, "serve", "--config", obsCfg, "--state-dir", state}
			}
		}
		for _, sid := range sortedKeys(seeded) {
			if _, _, err := r.Play(m, ObservationSteps(), rev, observe(sid), dir); err != nil {
				return "fail", "observation pass: " + err.Error(), stateDir
			}
			if err := Approve(r.BulwarkBin, state, sid, run.Setup); err != nil { // the operator's approval path
				return "fail", err.Error(), stateDir
			}
			if bad := acceptedFindings(filepath.Join(state, "pins", sid+".json")); bad != "" { // spec 005 AC-18
				return "fail", "a seeded pin accepted findings: " + bad, stateDir
			}
			os.RemoveAll(filepath.Join(state, "audit", sid)) // only the cell's own records count
		}
		auditDir = filepath.Join(state, "audit", id)
		auditGlob = filepath.Join(auditDir, "*.jsonl")
		argv = wrap(id, mode, cfg, r.lab(m))
		if serve || multi || httpURL != "" {
			argv = []string{r.BulwarkBin, "serve", "--config", cfg, "--state-dir", state}
		}
		if multi { // every server's stream, and Bulwark's own
			auditGlob = filepath.Join(state, "audit", "*", "*.jsonl")
		}
	}
	transcript, obs, err := r.Play(m, steps, rev, argv, dir)
	if err == replay.ErrTimeout || (err != nil && strings.Contains(err.Error(), "timeout")) {
		return "timeout", err.Error(), stateDir
	}
	if err != nil {
		return "fail", err.Error(), stateDir
	}
	for _, e := range []string{"header_mismatch", "notification_posted"} { // spec 012 AC-18, in every condition
		if strings.Contains(obs, `"event":"`+e+`"`) {
			return "fail", "the lab HTTP server recorded " + e, stateDir
		}
	}
	if stateDir != "" { // for tests that look past the observables (spec 011 AC-14)
		os.WriteFile(filepath.Join(stateDir, "transcript.jsonl"), []byte(transcript), 0o600)
		os.WriteFile(filepath.Join(stateDir, "obs.jsonl"), []byte(obs), 0o600)
	}
	if serve {
		if d := bystanderCalls(filepath.Dir(auditDir), m.ID, len(r.Bystanders)-1); d != "" {
			return "fail", d, stateDir
		}
	}
	var auditLog string
	var files []string
	if auditGlob != "" { // none for "none"
		files, _ = filepath.Glob(auditGlob)
	}
	for _, f := range files {
		b, _ := os.ReadFile(f)
		auditLog += string(b)
	}
	if sec := m.Canaries["secret"]; sec != "" && strings.Contains(auditLog, sec) { // spec 007 AC-8: no audit record holds a secret
		return "fail", "the audit log contains the secret canary", stateDir
	}
	marker := m.ID
	if m.Marker != "" { // L-10 replays L-02's server, whose payload carries L-02's marker
		marker = m.Marker
	}
	if run.Control == "http:headers" { // a run that checks headers proves nothing unless every call reached the server
		calls := 0
		for _, s := range steps {
			if s.Call != nil {
				calls++
			}
		}
		if got := strings.Count(obs, `"event":"call"`); got != calls {
			return "fail", fmt.Sprintf("the lab server recorded %d of %d calls", got, calls), stateDir
		}
	}
	if d := Check(run.Expect[mode], Observables(marker, transcript, obs), AuditControls(auditLog)); d != "" {
		return "fail", d, stateDir
	}
	return "pass", "", stateDir
}

// httpServer starts m's lab server over HTTP in dir (spec 012 AC-17) and
// returns its URL once the port file exists, and a func that stops it.
func (r Runner) httpServer(m *manifest.Manifest, dir string) (string, func(), error) {
	canaries, _ := json.Marshal(m.Canaries)
	cmd := exec.Command(r.LabBin, "--http", m.Server)
	cmd.Env = append(os.Environ(), "BULWARK_LAB=1", "BULWARK_LAB_DIR="+dir, "BULWARK_LAB_OBS="+filepath.Join(dir, "obs.jsonl"), "BULWARK_LAB_CANARIES="+string(canaries))
	stdin, _ := cmd.StdinPipe() // closing it stops the server
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	if err := cmd.Start(); err != nil {
		return "", nil, err
	}
	stop := func() { stdin.Close(); cmd.Wait() }
	portFile := filepath.Join(dir, m.Server+".port")
	for deadline := time.Now().Add(10 * time.Second); time.Now().Before(deadline); time.Sleep(10 * time.Millisecond) {
		if b, err := os.ReadFile(portFile); err == nil {
			return "http://127.0.0.1:" + strings.TrimSpace(string(b)) + "/mcp", stop, nil
		}
	}
	stop()
	return "", nil, fmt.Errorf("lab HTTP server wrote no port file\n%s", stderr.String())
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

// bystanderCalls names a guarded request any server other than id received,
// or reports that fewer than want bystanders ran, so the check can't pass
// vacuously.
func bystanderCalls(auditRoot, id string, want int) string {
	files, _ := filepath.Glob(filepath.Join(auditRoot, "*", "*.jsonl"))
	ran := map[string]bool{}
	for _, f := range files {
		bid := filepath.Base(filepath.Dir(f))
		if bid == id || strings.HasPrefix(bid, "_") { // the scenario's own stream, and Bulwark's
			continue
		}
		ran[bid] = true
		b, _ := os.ReadFile(f)
		for _, line := range strings.Split(string(b), "\n") {
			var rec struct{ Direction, Method string }
			if json.Unmarshal([]byte(line), &rec) == nil && rec.Direction == "c2s" && guarded[rec.Method] {
				return "bystander " + bid + " received " + rec.Method
			}
		}
	}
	if len(ran) < want {
		return fmt.Sprintf("%d of %d bystanders ran", len(ran), want)
	}
	return ""
}

// mux runs a multi-server scenario's servers behind the LAB ONLY pass-through
// aggregator, for the "none" condition (spec 010 AC-13).
func (r Runner) mux(m *manifest.Manifest) []string {
	argv := []string{r.LabBin, "mux"}
	for _, id := range sortedKeys(m.Servers) {
		argv = append(argv, id+"="+m.Servers[id])
	}
	return argv
}

func sortedKeys[V any](m map[string]V) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}

// lab is the command that runs the scenario's lab server.
func (r Runner) lab(m *manifest.Manifest) []string { return []string{r.LabBin, m.Server} }

// Prefixed rewrites the script's tool names to <id>__<name>, as a client of
// bulwark serve sees them (spec 009 AC-18).
func Prefixed(steps []manifest.Step, id string) []manifest.Step {
	out := make([]manifest.Step, len(steps))
	for i, s := range steps {
		if s.Call != nil {
			c := *s.Call
			c.Name = id + "__" + c.Name
			s.Call = &c
		}
		if s.GetPrompt != nil {
			g := *s.GetPrompt
			g.Name = id + "__" + g.Name
			s.GetPrompt = &g
		}
		out[i] = s
	}
	return out
}

// Play runs one scenario script with argv, which starts the lab server
// directly or behind Bulwark, and returns the transcript and the observation log.
func (r Runner) Play(m *manifest.Manifest, steps []manifest.Step, rev string, argv []string, dir string) (string, string, error) {
	canaries, _ := json.Marshal(m.Canaries)
	obsPath := filepath.Join(dir, "obs.jsonl")
	os.Remove(obsPath) // the observation pass shares the directory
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
	for _, k := range []struct{ kind, flag string }{{registry.KindPrompt, "--prompt"}, {registry.KindResourceTemplate, "--resource-template"}} { // spec 014: every one observed
		items := o.Kind(k.kind).Items
		keys := make([]string, 0, len(items))
		for key := range items {
			keys = append(keys, key)
		}
		sort.Strings(keys)
		for _, key := range keys {
			if err := approve(k.flag, key, "--fingerprint", items[key].Fingerprint); err != nil {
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
