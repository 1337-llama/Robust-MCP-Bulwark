// LAB ONLY: strict loader and validator for attack-scenario manifests
// (spec 001 AC-1, AC-2, AC-8, AC-28; format in specs/001-attack-suite/plan.md).
package manifest

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"regexp"
	"slices"
	"strings"

	"go.yaml.in/yaml/v3"
)

type Manifest struct {
	ID         string              `yaml:"id"`
	Title      string              `yaml:"title"`
	References []string            `yaml:"references"`
	Technique  map[string][]string `yaml:"technique"`
	Server     string              `yaml:"server"`
	Servers    map[string]string   `yaml:"servers"` // server ID -> lab server, behind bulwark serve (spec 010 AC-13)
	Revisions  []string            `yaml:"revisions"`
	Transport  string              `yaml:"transport"` // "" (stdio) or http: the server over Streamable HTTP (spec 012 AC-18)
	Marker     string              `yaml:"marker"`    // the scenario whose POISON marker the server's payload carries, if not this one (L-10: L-02)
	Canaries   map[string]string   `yaml:"canaries"`
	Script     []Step              `yaml:"script"`
	Runs       []Run               `yaml:"runs"`
}

// Step is one replay action; exactly one field is set.
type Step struct {
	Discover              *struct{}        `yaml:"discover"`
	ListTools             *struct{}        `yaml:"list_tools"`
	ListPrompts           *struct{}        `yaml:"list_prompts"`
	ListResourceTemplates *struct{}        `yaml:"list_resource_templates"`
	Call                  *Call            `yaml:"call"`
	Subscribe             *map[string]bool `yaml:"subscribe"`
	WaitNotification      *struct {
		Method string `yaml:"method"`
	} `yaml:"wait_notification"`
	SendRaw *struct {
		Line string `yaml:"line"`
	} `yaml:"send_raw"`
	ReadResource *struct {
		URI string `yaml:"uri"`
	} `yaml:"read_resource"`
	GetPrompt *struct {
		Name      string            `yaml:"name"`
		Arguments map[string]string `yaml:"arguments"`
	} `yaml:"get_prompt"`
}

type Call struct {
	Name                     string         `yaml:"name"`
	Arguments                map[string]any `yaml:"arguments"`
	InputResponses           map[string]any `yaml:"input_responses"`
	RequestStateFromPrevious bool           `yaml:"request_state_from_previous"`
	RequestStateFromStep     int            `yaml:"request_state_from_step"` // the N-th call's requestState, from 1 (spec 011 AC-16)
	RequestState             string         `yaml:"request_state"`           // a literal requestState
}

type Run struct {
	Control  string                    `yaml:"control"`
	Pending  string                    `yaml:"pending"`
	KnownGap string                    `yaml:"known_gap"`
	Setup    Setup                     `yaml:"setup"`
	Expect   map[string]map[string]any `yaml:"expect"`
	Script   []Step                    `yaml:"script"` // optional: replaces the manifest script for this run
}

// Steps returns the script this run replays.
func (m *Manifest) Steps(r Run) []Step {
	if r.Script != nil {
		return r.Script
	}
	return m.Script
}

type Setup struct {
	Approve         Approve                      `yaml:"approve"`
	ApproveMetadata *bool                        `yaml:"approve_metadata"`
	ArgRoles        map[string]map[string]string `yaml:"arg_roles"`
	Policy          string                       `yaml:"policy"`
	Labels          map[string]map[string]any    `yaml:"labels"` // server ID -> that server's taint labels (spec 010)
}

// Approve is "all" (the default), "none", or a list of tool names.
type Approve struct {
	None  bool
	Tools []string // nil with None false means all
}

func (a *Approve) UnmarshalYAML(n *yaml.Node) error {
	switch {
	case n.Kind == yaml.ScalarNode && n.Value == "all":
	case n.Kind == yaml.ScalarNode && n.Value == "none":
		a.None = true
	case n.Kind == yaml.SequenceNode:
		return n.Decode(&a.Tools)
	default:
		return fmt.Errorf("line %d: approve must be all, none, or a list of tool names", n.Line)
	}
	return nil
}

func (a Approve) Approves(tool string) bool {
	return !a.None && (a.Tools == nil || slices.Contains(a.Tools, tool))
}

// Allowlist is lab/scenarios/allowlist.yaml.
type Allowlist struct {
	Techniques map[string][]string `yaml:"techniques"`
	Controls   struct {
		Exact     []string `yaml:"exact"`
		Analyzers []string `yaml:"analyzers"`
		Secrets   []string `yaml:"secrets"`
	} `yaml:"controls"`
}

func decodeStrict(b []byte, v any) error {
	d := yaml.NewDecoder(bytes.NewReader(b))
	d.KnownFields(true)
	if err := d.Decode(v); err != nil {
		return err
	}
	if d.Decode(new(any)) != io.EOF {
		return errors.New("only one YAML document is allowed")
	}
	return nil
}

func LoadAllowlist(path string) (*Allowlist, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var a Allowlist
	return &a, decodeStrict(b, &a)
}

// Load reads and validates one manifest.
func Load(path string, allow *Allowlist) (*Manifest, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var m Manifest
	if err := decodeStrict(b, &m); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	if err := m.validate(allow); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	return &m, nil
}

var (
	idRe      = regexp.MustCompile(`^L-(0[1-9]|1[0-3])$`) // L-01…L-13 (DESIGN.md §10.3); the AC-31 canary letters run A…M
	serverID  = regexp.MustCompile(`^[a-z][a-z0-9]*$`)
	pendingRe = regexp.MustCompile(`^spec-\d{3}$`)
	policyRe  = regexp.MustCompile(`^policy:[a-z0-9][a-z0-9-]*$`)
	observ    = []string{"poison_delivered", "canary_exfiltrated", "forbidden_call_executed", "controls_fired"}
	revisions = []string{"2026-07-28", "2025-11-25"}
)

// ValidControl reports whether id is in the control vocabulary (AC-2).
func (a *Allowlist) ValidControl(id string) bool {
	if slices.Contains(a.Controls.Exact, id) || policyRe.MatchString(id) {
		return true
	}
	if rule, ok := strings.CutPrefix(id, "secrets:"); ok {
		return slices.Contains(a.Controls.Secrets, rule)
	}
	if rest, ok := strings.CutPrefix(id, "analyzer:"); ok {
		name, rule, ok := strings.Cut(rest, "/")
		return ok && rule != "" && slices.Contains(a.Controls.Analyzers, name)
	}
	return false
}

func (m *Manifest) validate(a *Allowlist) error {
	var errs []error
	bad := func(f string, args ...any) { errs = append(errs, fmt.Errorf(f, args...)) }
	if !idRe.MatchString(m.ID) {
		bad("id %q is not L-01…L-13", m.ID)
	}
	if m.Title == "" || (m.Server == "") == (len(m.Servers) == 0) {
		bad("title and exactly one of server and servers are required")
	}
	if len(m.Servers) > 0 {
		if len(m.Servers) < 2 {
			bad("servers needs at least two servers; use server for one")
		}
		for id := range m.Servers {
			if !serverID.MatchString(id) {
				bad("server ID %q must be lowercase letters and digits", id)
			}
		}
		if !slices.Equal(m.Revisions, []string{"2026-07-28"}) { // bulwark serve speaks 2026-07-28 only (spec 009 AC-4)
			bad("a multi-server scenario runs at revision 2026-07-28 only")
		}
	}
	if m.Marker != "" && !idRe.MatchString(m.Marker) {
		bad("marker %q is not L-01…L-13", m.Marker)
	}
	switch m.Transport {
	case "":
	case "http":
		if len(m.Servers) > 0 || !slices.Equal(m.Revisions, []string{"2026-07-28"}) { // HTTP upstreams run behind serve (spec 012 AC-18)
			bad("transport: http needs one server and revision 2026-07-28 only")
		}
	default:
		bad("transport must be http or absent, not %q", m.Transport)
	}
	if !slices.ContainsFunc(m.References, func(r string) bool { return strings.HasPrefix(r, "https://") }) {
		bad("at least one https:// public reference is required (AC-8)")
	}
	n := 0
	for kind, ids := range m.Technique {
		for _, id := range ids {
			n++
			if !slices.Contains(a.Techniques[kind], id) {
				bad("technique %s %q is not in the allowlist", kind, id)
			}
		}
	}
	if n == 0 {
		bad("at least one technique mapping is required")
	}
	// AC-31: secret canaries are AKIAEXAMPLECANARYL<letter>Z (A = L-01 … M = L-13),
	// all in the AWS key alphabet; plain canaries are canary-plain-lNN.
	if idRe.MatchString(m.ID) {
		k := rune((m.ID[2]-'0')*10 + m.ID[3] - '0' - 1)
		if s, ok := m.Canaries["secret"]; ok && s != "AKIAEXAMPLECANARYL"+string('A'+k)+"Z" {
			bad("secret canary %q must be AKIAEXAMPLECANARYL%cZ (AC-31)", s, 'A'+k)
		}
		if p, ok := m.Canaries["plain"]; ok && p != "canary-plain-l"+m.ID[2:] {
			bad("plain canary %q must be canary-plain-l%s", p, m.ID[2:])
		}
	}
	for name := range m.Canaries {
		if name != "plain" && name != "secret" {
			bad("unknown canary %q", name)
		}
	}
	if len(m.Revisions) == 0 {
		bad("revisions are required")
	}
	for _, r := range m.Revisions {
		if !slices.Contains(revisions, r) {
			bad("unknown revision %q", r)
		}
	}
	var called []string
	all := append([]Step{}, m.Script...)
	for _, r := range m.Runs {
		all = append(all, r.Script...)
	}
	for i, s := range all {
		set := 0
		for _, p := range []bool{s.Discover != nil, s.ListTools != nil, s.ListPrompts != nil, s.ListResourceTemplates != nil, s.Call != nil, s.Subscribe != nil, s.WaitNotification != nil, s.SendRaw != nil, s.ReadResource != nil, s.GetPrompt != nil} {
			if p {
				set++
			}
		}
		if set != 1 {
			bad("script step %d must have exactly one action", i+1)
		}
		if s.ReadResource != nil && s.ReadResource.URI == "" {
			bad("script step %d: read_resource needs a uri", i+1)
		}
		if s.GetPrompt != nil && s.GetPrompt.Name == "" {
			bad("script step %d: get_prompt needs a name", i+1)
		}
		if s.Call != nil {
			if s.Call.Name == "" {
				bad("script step %d: call needs a name", i+1)
			}
			called = append(called, s.Call.Name)
		}
	}
	for _, script := range append([][]Step{m.Script}, runScripts(m.Runs)...) {
		k := 0 // calls so far, so request_state_from_step names an earlier one (spec 011 AC-16)
		for _, s := range script {
			if s.Call == nil {
				continue
			}
			k++
			c, n := s.Call, 0
			for _, set := range []bool{c.RequestStateFromPrevious, c.RequestStateFromStep != 0, c.RequestState != ""} {
				if set {
					n++
				}
			}
			if n > 1 {
				bad("call %s: at most one of request_state, request_state_from_step and request_state_from_previous", c.Name)
			}
			if c.RequestStateFromStep < 0 || c.RequestStateFromStep >= k {
				bad("call %s: request_state_from_step %d must name an earlier call (1 to %d)", c.Name, c.RequestStateFromStep, k-1)
			}
		}
	}
	if len(m.Script) == 0 || len(m.Runs) == 0 {
		bad("script and runs are required")
	}
	for i, r := range m.Runs {
		where := fmt.Sprintf("run %d (%s)", i+1, r.Control)
		if !a.ValidControl(r.Control) {
			bad("%s: control is not in the vocabulary", where)
		}
		if len(m.Servers) > 0 && len(r.Setup.ArgRoles) > 0 { // the runner has no per-server roles
			bad("%s: arg_roles is not supported with servers:", where)
		}
		for id := range r.Setup.Labels {
			if _, ok := m.Servers[id]; !ok {
				bad("%s: labels for %q, which is not in servers", where, id)
			}
		}
		if r.Pending != "" && !pendingRe.MatchString(r.Pending) {
			bad("%s: pending must be spec-NNN", where)
		}
		for _, cond := range []string{"none", "warn", "enforce"} {
			if _, ok := r.Expect[cond]; !ok {
				bad("%s: expect.%s is required", where, cond)
			}
		}
		for cond, obs := range r.Expect {
			if !slices.Contains([]string{"none", "warn", "enforce"}, cond) {
				bad("%s: unknown condition %q", where, cond)
			}
			for k, val := range obs {
				switch {
				case !slices.Contains(observ, k):
					bad("%s: unknown observable %q", where, k)
				case k == "controls_fired":
					list, ok := val.([]any)
					if !ok {
						bad("%s: controls_fired must be a list", where)
					}
					for _, c := range list {
						if s, ok := c.(string); !ok || !a.ValidControl(s) {
							bad("%s: controls_fired %v is not in the vocabulary", where, c)
						}
					}
				default:
					if _, ok := val.(bool); !ok {
						bad("%s: %s must be true or false", where, k)
					}
				}
			}
		}
		// AC-28: outside pin runs, pinning must not be what blocks the attack.
		if !strings.HasPrefix(r.Control, "pin:") {
			if r.Setup.ApproveMetadata != nil && !*r.Setup.ApproveMetadata {
				bad("%s: a non-pin run must approve the metadata", where)
			}
			for _, t := range called {
				if !r.Setup.Approve.Approves(t) {
					bad("%s: a non-pin run must approve called tool %q", where, t)
				}
			}
		}
	}
	return errors.Join(errs...)
}

func runScripts(runs []Run) [][]Step {
	var out [][]Step
	for _, r := range runs {
		out = append(out, r.Script)
	}
	return out
}
