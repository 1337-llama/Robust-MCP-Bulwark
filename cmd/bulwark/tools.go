package main

import (
	"bufio"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/1337-llama/robust-mcp-bulwark/internal/audit"
	"github.com/1337-llama/robust-mcp-bulwark/internal/config"
	"github.com/1337-llama/robust-mcp-bulwark/internal/diff"
	"github.com/1337-llama/robust-mcp-bulwark/internal/jsonrpc"
	"github.com/1337-llama/robust-mcp-bulwark/internal/registry"
	"github.com/1337-llama/robust-mcp-bulwark/internal/state"
	"github.com/1337-llama/robust-mcp-bulwark/internal/taint"
	"github.com/1337-llama/robust-mcp-bulwark/internal/termsafe"
)

// openTTY is where interactive approval reads its confirmation: the terminal,
// never stdin, so piped input can't answer the prompt (spec 005 AC-10).
var openTTY = func() (io.ReadCloser, error) { return os.Open("/dev/tty") }

var errRefused = errors.New("refused")

type toolsEnv struct {
	id, stateDir string
	pins         registry.Store
	obs          registry.ObservedStore
	roles        map[string]map[string]string // tool -> argument -> role (configuration only, decision 39)
	labels       taint.Labels                 // taint labels (configuration only, spec 010)
	stdin        io.Reader
	out, err     io.Writer
}

// Row is one line of `tools list` (spec 005 AC-4).
type Row struct {
	Kind        string   `json:"kind"` // command | tool | metadata
	Name        string   `json:"name"`
	State       string   `json:"state"`
	Reason      string   `json:"reason,omitempty"`
	Approved    string   `json:"approved_fingerprint,omitempty"`
	Observed    string   `json:"observed_fingerprint,omitempty"`
	Findings    int      `json:"findings"`
	MaxSeverity string   `json:"max_severity,omitempty"`
	Labels      []string `json:"labels,omitempty"`    // a tool's effective taint labels (spec 010 AC-11)
	Unlabeled   bool     `json:"unlabeled,omitempty"` // no labels configured: the labels are the default
}

func tools(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		fmt.Fprint(stderr, usage)
		return 2
	}
	sub := args[0]
	fs := flag.NewFlagSet("tools "+sub, flag.ContinueOnError)
	fs.SetOutput(stderr)
	id := fs.String("server-id", "", "server identifier")
	stateDir := fs.String("state-dir", defaultStateDir(), "state directory")
	cfgPath := fs.String("config", defaultConfig(), "configuration file (for arg_roles)")
	asJSON := fs.Bool("json", false, "list: print JSON")
	metadata := fs.Bool("metadata", false, "the server metadata instead of a tool")
	command := fs.Bool("command", false, "the server command")
	fp := fs.String("fingerprint", "", "approve: the reviewed fingerprint")
	all := fs.Bool("all", false, "approve: every pending or changed item listed in --fingerprints")
	fpFile := fs.String("fingerprints", "", "approve --all: a `tools list --json` file")
	flagArgs, rest := splitArgs(args[1:])
	if err := fs.Parse(flagArgs); err != nil {
		return 2
	}
	if !state.ValidServerID(*id) {
		fmt.Fprintln(stderr, "bulwark: tools: --server-id is required, must match", state.ValidID, "and must not be . or .. or end in .observed")
		return 2
	}
	// AC-16: the same state_dir checks as wrap, refusing any group- or world-writable entry.
	if _, err := state.Prepare(*stateDir, "enforce"); err != nil {
		fmt.Fprintln(stderr, "bulwark: tools:", err)
		return 1
	}
	e := &toolsEnv{id: *id, stateDir: *stateDir, stdin: stdin, out: stdout, err: stderr,
		pins: registry.Store{Path: filepath.Join(*stateDir, "pins", *id+".json")},
		obs:  registry.ObservedStore{Path: filepath.Join(*stateDir, "pins", *id+".observed.json")}}
	if cfg, err := config.Load(*cfgPath); err == nil {
		e.roles, e.labels = cfg.Servers[*id].ArgRoles, cfg.Servers[*id].Labels
	} else if fi, serr := os.Stat(*cfgPath); serr == nil && fi.Size() > 0 {
		fmt.Fprintln(stderr, "bulwark: tools: warning: configuration not read, so argument roles are not shown:", termsafe.String(err.Error()))
	}
	name := ""
	if len(rest) > 0 {
		name = rest[0]
	}
	var err error
	code := 0
	switch sub {
	case "list":
		code, err = e.list(*asJSON)
	case "diff":
		err = e.diff(name, *metadata, *command)
	case "approve":
		err = e.approve(name, *metadata, *command, *fp, *all, *fpFile)
	case "reject":
		err = e.reject(name, *metadata)
	default:
		fmt.Fprint(stderr, usage)
		return 2
	}
	switch {
	case errors.Is(err, errRefused):
		fmt.Fprintln(stderr, "bulwark: tools:", err)
		return 3
	case errors.Is(err, flag.ErrHelp):
		fmt.Fprintln(stderr, "bulwark: tools:", err)
		return 2
	case err != nil:
		fmt.Fprintln(stderr, "bulwark: tools:", err)
		return 1
	}
	return code
}

// splitArgs separates flags from the positional TOOL so either order works.
func splitArgs(args []string) (flags, rest []string) {
	takesValue := map[string]bool{"--server-id": true, "--state-dir": true, "--config": true, "--fingerprint": true, "--fingerprints": true,
		"-server-id": true, "-state-dir": true, "-config": true, "-fingerprint": true, "-fingerprints": true}
	for i := 0; i < len(args); i++ {
		a := args[i]
		switch {
		case a == "--":
			return flags, append(rest, args[i+1:]...)
		case strings.HasPrefix(a, "-"):
			flags = append(flags, a)
			if takesValue[a] && i+1 < len(args) {
				flags = append(flags, args[i+1])
				i++
			}
		default:
			rest = append(rest, a)
		}
	}
	return flags, rest
}

func (e *toolsEnv) load() (*registry.File, *registry.Observed, error) {
	f, err := e.pins.Load()
	if err != nil {
		return nil, nil, err
	}
	o, err := e.obs.Load()
	return f, o, err
}

func short(fp string) string {
	fp = strings.TrimPrefix(fp, "sha256:")
	if len(fp) > 12 {
		return fp[:12]
	}
	return fp
}

var severities = map[string]int{"info": 0, "low": 1, "medium": 2, "high": 3}

// labelWarnings prints spec 010 AC-11's two warnings on stderr, so the table
// and the JSON stay parseable.
func (e *toolsEnv) labelWarnings(rows []Row, o *registry.Observed) {
	n := 0
	for _, r := range rows {
		if r.Kind == "tool" && len(e.labels.Tools[r.Name]) == 0 {
			n++
		}
	}
	if n > 0 {
		fmt.Fprintf(e.err, "bulwark: tools: warning: taint.unlabeled: %d tools have no labels and count as untrusted sources and egress sinks\n", n)
	}
	var unknown []string
	for name := range e.labels.Tools {
		if o.Tools[name] == nil {
			unknown = append(unknown, name)
		}
	}
	sort.Strings(unknown)
	for _, name := range unknown {
		fmt.Fprintln(e.err, "bulwark: tools: warning: labels.unknown_item:", termsafe.String(name))
	}
}

func (e *toolsEnv) rows(f *registry.File, o *registry.Observed) []Row {
	var rows []Row
	cmd := Row{Kind: "command", Name: "(command)", State: registry.CommandState(f, o), Approved: f.CommandDigest}
	if o.Command != nil {
		cmd.Observed = o.Command.Digest
	}
	rows = append(rows, cmd)
	mismatch := registry.CommandMismatch(f, o)
	names := map[string]bool{}
	for n := range f.Tools {
		names[n] = true
	}
	for n := range o.Tools {
		names[n] = true
	}
	dups := map[string]bool{}
	for _, d := range o.Duplicates {
		dups[d], names[d] = true, true
	}
	sorted := make([]string, 0, len(names))
	for n := range names {
		sorted = append(sorted, n)
	}
	sort.Strings(sorted)
	for _, n := range sorted {
		r := e.row("tool", n, f.Tools[n], o.Tools[n], dups[n], mismatch)
		r.Labels, _ = e.labels.For("tools/call", n)
		r.Unlabeled = len(e.labels.Tools[n]) == 0
		rows = append(rows, r)
	}
	return append(rows, e.row("metadata", "(metadata)", f.Metadata, o.Metadata, false, mismatch))
}

func (e *toolsEnv) row(kind, name string, pin *registry.Pin, obs *registry.ObservedItem, dup, mismatch bool) Row {
	r := Row{Kind: kind, Name: name}
	r.State, r.Reason = registry.ItemState(pin, obs, dup, mismatch)
	if pin != nil && pin.Status == "approved" {
		r.Approved = pin.Fingerprint
	}
	max := -1
	if obs != nil {
		r.Observed = obs.Fingerprint
		for _, f := range obs.Findings {
			r.Findings++
			if s := severities[f.Severity]; s > max {
				max, r.MaxSeverity = s, f.Severity
			}
		}
	}
	if kind == "tool" {
		if n := len(e.unknownRoles(name, obs)); n > 0 { // counted with the findings (AC-6)
			r.Findings += n
			if max < 2 {
				r.MaxSeverity = "medium"
			}
		}
	}
	return r
}

// needsReview: anything observed that isn't approved and unchanged (AC-5).
func needsReview(r Row) bool { return r.State != "approved" && r.State != "not-seen" }

func (e *toolsEnv) list(asJSON bool) (int, error) {
	if _, err := os.Stat(e.obs.Path); errors.Is(err, os.ErrNotExist) {
		return 0, fmt.Errorf("no observation yet for %s: run the server through bulwark wrap first", e.id) // a check must not pass before the gateway ran
	}
	f, o, err := e.load()
	if err != nil {
		return 0, err
	}
	rows := e.rows(f, o)
	e.labelWarnings(rows, o)
	code := 0
	for _, r := range rows {
		if needsReview(r) {
			code = 3
		}
	}
	if asJSON {
		b, _ := json.MarshalIndent(map[string]any{"server_id": e.id, "items": rows}, "", "  ")
		fmt.Fprintln(e.out, asciiJSON(b))
		return code, nil
	}
	fmt.Fprintf(e.out, "%-32s %-22s %-12s %-12s %-14s %s\n", "NAME", "STATE", "APPROVED", "OBSERVED", "FINDINGS", "LABELS")
	for _, r := range rows {
		st := r.State
		if r.Reason != "" {
			st += " (" + r.Reason + ")"
		}
		fnd := fmt.Sprint(r.Findings)
		if r.MaxSeverity != "" {
			fnd += " max " + r.MaxSeverity
		}
		lbl := strings.Join(r.Labels, ",")
		if r.Kind == "tool" && len(e.labels.Tools[r.Name]) == 0 {
			lbl = "unlabeled"
		}
		fmt.Fprintf(e.out, "%-32s %-22s %-12s %-12s %-14s %s\n", termsafe.String(r.Name), st, short(r.Approved), short(r.Observed), fnd, lbl)
	}
	return code, nil
}

// properties lists a tool's top-level inputSchema property names.
func properties(obs *registry.ObservedItem) []string {
	if obs == nil {
		return nil
	}
	v, err := jsonrpc.ParseValue(obs.Snapshot, 64)
	if err != nil {
		return nil
	}
	var out []string
	if props := v.Get("inputSchema").Get("properties"); props != nil && props.Kind == jsonrpc.Object {
		for _, m := range props.Members {
			out = append(out, m.Name)
		}
	}
	return out
}

func (e *toolsEnv) unknownRoles(tool string, obs *registry.ObservedItem) []string {
	props := map[string]bool{}
	for _, p := range properties(obs) {
		props[p] = true
	}
	var out []string
	for arg := range e.roles[tool] {
		if !props[arg] {
			out = append(out, arg)
		}
	}
	sort.Strings(out)
	return out
}

// asciiJSON escapes DEL and every non-ASCII code point as \uXXXX. Non-ASCII occurs
// only inside JSON strings, so the result is the same JSON, and no hidden or
// bidi character reaches a terminal (AC-7). encoding/json already escapes Cc.
func asciiJSON(b []byte) string {
	var sb strings.Builder
	for _, r := range string(b) {
		switch {
		case r < 0x7f:
			sb.WriteRune(r)
		case r > 0xFFFF:
			r -= 0x10000
			fmt.Fprintf(&sb, `\u%04x\u%04x`, 0xD800+(r>>10), 0xDC00+(r&0x3FF))
		default:
			fmt.Fprintf(&sb, `\u%04x`, r)
		}
	}
	return sb.String()
}

func render(v any) string {
	b, _ := json.Marshal(v)
	return termsafe.String(string(b)) // every server-supplied byte is escaped (AC-7)
}

func (e *toolsEnv) diff(name string, metadata, command bool) error {
	f, o, err := e.load()
	if err != nil {
		return err
	}
	if command {
		return e.diffCommand(f, o)
	}
	shown := 0
	for _, r := range e.rows(f, o) {
		if r.Kind == "command" || (metadata && r.Kind != "metadata") || (name != "" && (r.Kind != "tool" || r.Name != name)) {
			continue
		}
		if name == "" && !metadata && !needsReview(r) {
			continue
		}
		pin, obs := f.Tools[r.Name], o.Tools[r.Name]
		if r.Kind == "metadata" {
			pin, obs = f.Metadata, o.Metadata
		}
		e.diffItem(r, pin, obs)
		shown++
	}
	if shown == 0 {
		fmt.Fprintln(e.out, "Nothing to review.")
	}
	return nil
}

func (e *toolsEnv) diffItem(r Row, pin *registry.Pin, obs *registry.ObservedItem) {
	st := r.State
	if r.Reason != "" {
		st += " (" + r.Reason + ")"
	}
	fmt.Fprintf(e.out, "== %s %s: %s\n", r.Kind, termsafe.String(r.Name), st)
	var old, cur []byte
	if pin != nil && pin.Snapshot != nil {
		old, _ = json.Marshal(pin.Snapshot)
	}
	if obs != nil {
		cur = obs.Snapshot
	}
	changes, err := diff.JSON(old, cur)
	if err != nil {
		fmt.Fprintln(e.out, "   (cannot diff:", termsafe.String(err.Error())+")")
	}
	for _, c := range changes {
		oldS, oldOK := c.Old.(string)
		newS, newOK := c.New.(string)
		if c.Op == "changed" && oldOK && newOK && (len(oldS) > 80 || len(newS) > 80) { // a line diff (AC-6)
			fmt.Fprintf(e.out, "~ %s\n", termsafe.String(c.Path))
			for _, l := range diff.Lines(oldS, newS) {
				fmt.Fprintln(e.out, "    "+termsafe.String(l))
			}
			continue
		}
		switch c.Op {
		case "added":
			fmt.Fprintf(e.out, "+ %s: %s\n", termsafe.String(c.Path), render(c.New))
		case "removed":
			fmt.Fprintf(e.out, "- %s: %s\n", termsafe.String(c.Path), render(c.Old))
		default:
			fmt.Fprintf(e.out, "~ %s: %s -> %s\n", termsafe.String(c.Path), render(c.Old), render(c.New))
		}
	}
	if obs != nil {
		for _, f := range obs.Findings {
			fmt.Fprintf(e.out, "! %s %s/%s at %s\n", f.Severity, f.Analyzer, f.Rule, termsafe.String(f.Location))
		}
	}
	if r.Kind == "tool" {
		for _, p := range properties(obs) {
			role := e.roles[r.Name][p]
			if role == "" {
				role = "no role"
			}
			fmt.Fprintf(e.out, "  property %s: %s\n", termsafe.String(p), role)
		}
		for _, p := range e.unknownRoles(r.Name, obs) {
			fmt.Fprintf(e.out, "! warning roles.unknown_param: arg_roles names %s, which inputSchema doesn't have\n", termsafe.String(p))
		}
	}
	if obs != nil && r.State != "approved" && r.State != "duplicate" { // AC-8: the exact approve command
		target := "--metadata"
		if r.Kind == "tool" {
			target = shellQuote(r.Name)
		}
		fmt.Fprintf(e.out, "approve with: bulwark tools approve --server-id %s %s --fingerprint %s\n", e.id, termsafe.String(target), obs.Fingerprint)
	}
}

func shellQuote(s string) string {
	if s != "" && strings.Trim(s, "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_.-") == "" {
		return s
	}
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}

func (e *toolsEnv) diffCommand(f *registry.File, o *registry.Observed) error {
	fmt.Fprintf(e.out, "== command: %s\n", registry.CommandState(f, o))
	fmt.Fprintf(e.out, "approved digest: %s\n", f.CommandDigest)
	if o.Command == nil {
		fmt.Fprintln(e.out, "no command observed")
		return nil
	}
	c := o.Command
	fmt.Fprintf(e.out, "observed digest: %s\nargv: %s\nexecutable: %s (sha256 %s)\n", c.Digest, render(c.Argv), termsafe.String(c.Executable), c.ExecutableSHA256)
	fmt.Fprintf(e.out, "approve with: bulwark tools approve --server-id %s --command --fingerprint %s\n", e.id, c.Digest)
	return nil
}

// approve is the locked transaction of plan.md (spec 005 AC-9 to AC-13).
func (e *toolsEnv) approve(name string, metadata, command bool, fp string, all bool, fpFile string) error {
	if all {
		if fpFile == "" {
			return fmt.Errorf("%w: --all needs --fingerprints FILE (AC-11)", errRefused)
		}
		return e.approveAll(fpFile)
	}
	if (name == "") == !(metadata || command) || (metadata && command) {
		return fmt.Errorf("%w: name exactly one of TOOL, --metadata or --command", flag.ErrHelp)
	}
	if fp == "" { // AC-10: interactive only
		f, o, err := e.load()
		if err != nil {
			return err
		}
		item := e.observedFingerprint(o, name, metadata, command)
		if item == "" {
			return fmt.Errorf("%w: %s has not been observed", errRefused, describe(name, metadata, command))
		}
		if !isTerminal(e.stdin) {
			return fmt.Errorf("%w: without --fingerprint, approve needs a terminal", flag.ErrHelp)
		}
		if command {
			e.diffCommand(f, o)
		} else {
			e.diff(name, metadata, false)
		}
		want := short(item)
		if len(want) < 8 {
			return fmt.Errorf("%w: the observed fingerprint %q is malformed", errRefused, termsafe.String(item))
		}
		want = want[:8]
		fmt.Fprintf(e.err, "Type %s (the first 8 hex digits of the fingerprint) to approve: ", want)
		tty, err := openTTY()
		if err != nil {
			return fmt.Errorf("%w: cannot open the terminal: %v", flag.ErrHelp, err)
		}
		line, _ := bufio.NewReader(tty).ReadString('\n')
		tty.Close()
		if strings.TrimSpace(line) != want {
			return fmt.Errorf("%w: confirmation did not match", errRefused)
		}
		fp = item
	}
	return e.approveOne(name, metadata, command, fp)
}

func describe(name string, metadata, command bool) string {
	switch {
	case metadata:
		return "the metadata"
	case command:
		return "the command"
	}
	return "tool " + termsafe.String(name)
}

func (e *toolsEnv) observedFingerprint(o *registry.Observed, name string, metadata, command bool) string {
	switch {
	case command && o.Command != nil:
		return o.Command.Digest
	case metadata && o.Metadata != nil:
		return o.Metadata.Fingerprint
	case name != "" && o.Tools[name] != nil:
		return o.Tools[name].Fingerprint
	}
	return ""
}

// isTerminal is a variable so tests can stand in for a terminal.
var isTerminal = func(r io.Reader) bool {
	f, ok := r.(*os.File)
	if !ok {
		return false
	}
	fi, err := f.Stat()
	return err == nil && fi.Mode()&os.ModeCharDevice != 0
}

func (e *toolsEnv) approveOne(name string, metadata, command bool, fp string) error {
	var detail map[string]any
	err := e.audited(func(f *registry.File) error {
		o, err := e.obs.Load() // reloaded under the pin-store lock (plan.md step 2)
		if err != nil {
			return err
		}
		detail, err = applyApproval(f, o, name, metadata, command, fp, time.Now())
		return err
	}, &detail)
	if err == nil {
		fmt.Fprintf(e.out, "approved %s (%s)\n", describe(name, metadata, command), fp)
	}
	return err
}

// applyApproval recomputes the fingerprint from the observed snapshot and
// requires recomputed = observed = reviewed before writing the pin (AC-9).
func applyApproval(f *registry.File, o *registry.Observed, name string, metadata, command bool, fp string, now time.Time) (map[string]any, error) {
	if f.SchemaVersion == 0 {
		f.SchemaVersion = 1
	}
	if f.ServerID == "" {
		f.ServerID = o.ServerID
	}
	if command { // AC-9a
		if o.Command == nil || o.Command.Digest != fp {
			return nil, fmt.Errorf("%w: the observed command digest is not %s", errRefused, fp)
		}
		old := f.CommandDigest
		f.CommandDigest = o.Command.Digest
		return map[string]any{"action": "approve", "item": "command", "old": old, "new": fp, "findings_accepted": 0}, nil
	}
	obs := o.Metadata
	var pin *registry.Pin = f.Metadata
	if !metadata {
		obs, pin = o.Tools[name], f.Tools[name]
		for _, d := range o.Duplicates {
			if d == name {
				return nil, fmt.Errorf("%w: %s is listed more than once; nothing to approve", errRefused, termsafe.String(name))
			}
		}
	}
	if obs == nil {
		return nil, fmt.Errorf("%w: %s has not been observed", errRefused, describe(name, metadata, false))
	}
	v, err := jsonrpc.ParseValue(obs.Snapshot, 64)
	if err != nil {
		return nil, fmt.Errorf("%w: the observed snapshot does not parse: %v", errRefused, err)
	}
	var exclude []string
	if pin != nil {
		exclude = pin.ExcludeFields
	}
	recomputed := registry.Metadata(v)
	if !metadata {
		recomputed = registry.Tool(v, exclude)
	}
	if recomputed != obs.Fingerprint || obs.Fingerprint != fp {
		return nil, fmt.Errorf("%w: fingerprints differ (reviewed %s, observed %s, recomputed %s); run tools diff again", errRefused, fp, obs.Fingerprint, recomputed)
	}
	accepted := []registry.Finding{}
	for _, x := range obs.Findings {
		accepted = append(accepted, registry.Finding{Analyzer: x.Analyzer, Rule: x.Rule, Location: x.Location})
	}
	old := ""
	if pin != nil {
		old = pin.Fingerprint
	}
	snap := json.RawMessage(obs.Snapshot)
	item := "tool " + name
	if metadata {
		if f.Metadata == nil {
			f.Metadata = &registry.Pin{ExcludeFields: []string{}}
		}
		f.Metadata.Fingerprint, f.Metadata.Snapshot, f.Metadata.Status = fp, snap, "approved"
		f.Metadata.ApprovedAt, f.Metadata.FindingsAtApproval = now.UTC().Format(time.RFC3339), accepted
		item = "metadata"
	} else {
		if f.Tools == nil {
			f.Tools = map[string]*registry.Pin{}
		}
		registry.Approve(f, name, fp, snap, accepted, now)
	}
	return map[string]any{"action": "approve", "item": item, "old": old, "new": fp, "findings_accepted": len(accepted)}, nil
}

func (e *toolsEnv) approveAll(file string) error {
	b, err := os.ReadFile(file)
	if err != nil {
		return err
	}
	var listed struct{ Items []Row }
	if err := json.Unmarshal(b, &listed); err != nil {
		return fmt.Errorf("%s: %w", file, err)
	}
	want := map[string]string{}
	for _, r := range listed.Items {
		if r.Kind != "command" { // the command is always approved on its own (AC-13)
			want[r.Kind+"\x00"+r.Name] = r.Observed
		}
	}
	f, o, err := e.load()
	if err != nil {
		return err
	}
	n := 0
	for _, r := range e.rows(f, o) {
		if (r.State != "pending" && r.State != "changed") || r.Kind == "command" || want[r.Kind+"\x00"+r.Name] != r.Observed || r.Observed == "" {
			continue
		}
		if r.MaxSeverity == "high" { // never accept a high finding in bulk (cf. spec 004 AC-12)
			fmt.Fprintf(e.err, "skipped %s %s: it has a high finding; review it with tools diff and approve it on its own\n", r.Kind, termsafe.String(r.Name))
			continue
		}
		name := r.Name
		if r.Kind == "metadata" {
			name = ""
		}
		if err := e.approveOne(name, r.Kind == "metadata", false, r.Observed); err != nil {
			return err
		}
		n++
	}
	fmt.Fprintf(e.out, "approved %d items\n", n)
	return nil
}

func (e *toolsEnv) reject(name string, metadata bool) error {
	if (name == "") == !metadata {
		return fmt.Errorf("%w: name exactly one of TOOL or --metadata", flag.ErrHelp)
	}
	var detail map[string]any
	err := e.audited(func(f *registry.File) error {
		if f.SchemaVersion == 0 {
			f.SchemaVersion = 1
		}
		pin := f.Metadata
		if !metadata {
			if f.Tools == nil {
				f.Tools = map[string]*registry.Pin{}
			}
			pin = f.Tools[name]
		}
		if pin == nil {
			pin = &registry.Pin{ExcludeFields: []string{}, FindingsAtApproval: []registry.Finding{}}
			if metadata {
				f.Metadata = pin
			} else {
				f.Tools[name] = pin
			}
		}
		old := pin.Fingerprint
		pin.Status = "rejected" // AC-12: hidden in enforce; learn never re-approves it
		item := "tool " + name
		if metadata {
			item = "metadata"
		}
		detail = map[string]any{"action": "reject", "item": item, "old": old, "new": old, "findings_accepted": 0}
		return nil
	}, &detail)
	if err == nil {
		fmt.Fprintf(e.out, "rejected %s\n", describe(name, metadata, false))
	}
	return err
}

// audited applies fn under the pin-store lock and writes the audit record
// before saving: if the record can't be written, nothing changes. If the save
// fails after the record, a second record says so (AC-14).
func (e *toolsEnv) audited(fn func(*registry.File) error, detail *map[string]any) error {
	recorded := false
	err := e.pins.UpdateThen(fn, func() error {
		if err := e.record(*detail); err != nil {
			return fmt.Errorf("audit record not written, nothing changed: %w", err)
		}
		recorded = true
		return nil
	})
	if err != nil && recorded {
		failed := map[string]any{"action": (*detail)["action"].(string) + "_failed", "item": (*detail)["item"], "error": err.Error()}
		if rerr := e.record(failed); rerr != nil {
			fmt.Fprintln(e.err, "bulwark: tools: also failed to record the failure:", rerr)
		}
	}
	return err
}

// record appends to the per-server CLI audit chain under the lock (AC-14).
func (e *toolsEnv) record(detail map[string]any) error {
	return audit.Append(filepath.Join(e.stateDir, "audit", e.id, "cli.jsonl"), filepath.Join(e.stateDir, "audit.key"), time.Now,
		audit.Record{Event: "pin_event", ServerID: e.id, Detail: detail})
}
