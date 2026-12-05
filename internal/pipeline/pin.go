package pipeline

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/1337-llama/robust-mcp-bulwark/internal/analyzers"
	"github.com/1337-llama/robust-mcp-bulwark/internal/jsonrpc"
	"github.com/1337-llama/robust-mcp-bulwark/internal/registry"
	"github.com/1337-llama/robust-mcp-bulwark/internal/uritmpl"
)

// Pins applies tool and metadata pinning (spec 003 AC-9 to AC-13): it filters
// tools/list results, blocks calls to tools that are not visible, and reduces
// unapproved server metadata. In learn mode it pins what it sees.
type Pins struct {
	Store         registry.Store
	ServerID      string
	CommandDigest string
	Now           func() time.Time
	Event         func(detail map[string]any) // writes a pin_event audit record
	// Analyzers run on every tool (CH-1) and the metadata (CH-2); a high
	// finding feeds the decision table (spec 003 AC-14, spec 004 AC-10). nil: none.
	Analyzers *analyzers.Set
	// Observed receives what the gateway sees, in every mode (spec 005 AC-1);
	// Command is the launched command recorded there. nil: not recorded.
	Observed *registry.ObservedStore
	Command  *registry.Command
	// Re-check settings (AC-15b, AC-16a, AC-17). MaxAge and MinAge both 0 re-check before every call.
	MaxAge, MinAge, Timeout time.Duration

	mu       sync.Mutex
	mode     string
	revision string
	gw       Gateway // set by Attach; nil disables gateway-originated requests
	discover bool    // Bulwark's own server/discover has been sent or was not needed (AC-15)
	state    map[*kind]*kindState
	caps     map[string]bool // capabilities of the latest metadata; nil: none seen yet
	listed   map[string]bool // URIs of the latest resources/list the client asked for (spec 014 AC-6); a re-check never fetches it, so a removed resource stays readable until the next one
	resFresh bool            // a resources/list request without a cursor started a new listing
}

// kind is one pinned item kind (spec 014 plan.md): its listing, its key, and
// the request it guards. Every kind goes through the same listing, view and
// re-check code.
type kind struct {
	name       string // detail key and detail.kind: "tool"
	list       string // listing method
	array      string // result array of the listing
	key        string // key member of each item
	guarded    string // the request the visible items allow
	listenFlag string // subscriptions/listen notification flag (2026-07-28)
	changed    string // list_changed notification method
	channel    string // analyzer channel
	capability string // server capability that offers the kind; "" for tools (spec 003 is unconditional)
	unknown    string // error message for a refused request, before the key
	pins       func(*registry.File) map[string]*registry.Pin
	observe    func(*registry.Observed, registry.Listing, time.Time)
}

var toolKind = &kind{
	name: "tool", list: "tools/list", array: "tools", key: "name", guarded: "tools/call",
	listenFlag: "toolsListChanged", changed: "notifications/tools/list_changed", channel: "CH-1", unknown: "Unknown tool: ",
	pins:    func(f *registry.File) map[string]*registry.Pin { return f.Tools },
	observe: func(o *registry.Observed, l registry.Listing, now time.Time) { o.ReplaceTools(l, now) },
}

var promptKind = &kind{
	name: registry.KindPrompt, list: "prompts/list", array: "prompts", key: "name", guarded: "prompts/get",
	listenFlag: "promptsListChanged", changed: "notifications/prompts/list_changed", channel: "CH-4", capability: "prompts", unknown: "Unknown prompt: ",
	pins: func(f *registry.File) map[string]*registry.Pin { return f.Prompts },
	observe: func(o *registry.Observed, l registry.Listing, now time.Time) {
		o.ReplaceKind(registry.KindPrompt, l, now)
	},
}

// templateKind guards resources/read by URI, not by key (spec 014 AC-6; see readControl).
var templateKind = &kind{
	name: registry.KindResourceTemplate, list: "resources/templates/list", array: "resourceTemplates", key: "uriTemplate", guarded: "resources/read",
	listenFlag: "resourcesListChanged", changed: "notifications/resources/list_changed", channel: "CH-5", capability: "resources",
	pins: func(f *registry.File) map[string]*registry.Pin { return f.ResourceTemplates },
	observe: func(o *registry.Observed, l registry.Listing, now time.Time) {
		o.ReplaceKind(registry.KindResourceTemplate, l, now)
	},
}

// kinds in the order they are checked.
var kinds = []*kind{toolKind, promptKind, templateKind}

func kindByChange(method string) *kind {
	for _, k := range kinds {
		if k.changed == method {
			return k
		}
	}
	return nil
}

func kindByList(method string) *kind {
	for _, k := range kinds {
		if k.list == method {
			return k
		}
	}
	return nil
}

func kindByGuard(method string) *kind {
	for _, k := range kinds {
		if k.guarded == method {
			return k
		}
	}
	return nil
}

// kindState is what Pins knows about one kind (callers hold p.mu).
type kindState struct {
	listen  *jsonrpc.Value            // id of the open subscriptions/listen stream with this kind's flag (2026-07-28)
	defs    map[string]*jsonrpc.Value // the latest listing's definitions, for re-deciding on a store change (AC-14a)
	listing registry.Listing          // the current listing, for the observation file
	view    view
	exclude map[string][]string // last exclude_fields seen per item (AC-3)
	hidden  map[string]string   // key -> "" if allowed, else the control that hid it (latest listing)
	seen    map[string]bool     // keys in the current (possibly paginated) listing
	dup     map[string]bool     // keys seen more than once in it
	fresh   bool                // a listing request without a cursor started a new listing
}

func (p *Pins) st(k *kind) *kindState {
	if p.state == nil {
		p.state = map[*kind]*kindState{}
	}
	if p.state[k] == nil {
		p.state[k] = &kindState{}
	}
	return p.state[k]
}

func (*Pins) Name() string { return "pins" }

func (p *Pins) Match(m *jsonrpc.Message, d Direction, s *Session) bool {
	switch {
	case d == ServerToClient && m.Kind == jsonrpc.Response && s.Method == "subscriptions/listen":
		return true // the stream closed
	case d == ServerToClient && m.Kind == jsonrpc.Response && m.Root.Get("result") != nil:
		return kindByList(s.Method) != nil || s.Method == "resources/list" || s.Method == "server/discover" || s.Method == "initialize"
	case d == ClientToServer && m.Kind == jsonrpc.Request:
		return true // guarded requests, listings, subscriptions/listen, and the first modern request (AC-15)
	}
	return false
}

func (p *Pins) Handle(ctx context.Context, m *jsonrpc.Message, d Direction, s *Session) (Verdict, *jsonrpc.Message, []Finding, []string, error) {
	var pre []Finding
	var preControls []string
	if d == ClientToServer {
		pre, preControls = p.ownDiscover(ctx, m, s)
	}
	p.mu.Lock()
	p.mode, p.revision = s.Mode, s.Revision
	switch {
	case d == ClientToServer && m.Method == "subscriptions/listen":
		for _, k := range kinds {
			if v := m.Root.Get("params").Get("notifications").Get(k.listenFlag); v != nil && v.Kind == jsonrpc.Bool && v.Bool {
				p.st(k).listen = m.ID
			}
		}
	case d == ServerToClient && s.Method == "subscriptions/listen":
		for _, k := range kinds {
			if st := p.st(k); st.listen != nil && string(jsonrpc.Serialize(st.listen)) == string(jsonrpc.Serialize(m.ID)) {
				st.listen = nil
			}
		}
	}
	p.mu.Unlock()
	if m.Method == "subscriptions/listen" || s.Method == "subscriptions/listen" {
		return Forward, m, pre, preControls, nil
	}
	if k := kindByList(m.Method); d == ClientToServer && k != nil {
		if m.Root.Get("params").Get("cursor") == nil {
			p.mu.Lock()
			p.st(k).fresh = true
			p.mu.Unlock()
		}
		return Forward, m, pre, preControls, nil
	}
	if k := kindByGuard(m.Method); d == ClientToServer && k != nil {
		v, r, f, c, err := p.call(ctx, k, m, s)
		return v, r, append(pre, f...), dedupe(append(preControls, c...)), err
	}
	if d == ClientToServer {
		if m.Method == "resources/list" && m.Root.Get("params").Get("cursor") == nil {
			p.mu.Lock()
			p.resFresh = true
			p.mu.Unlock()
		}
		return Forward, m, pre, preControls, nil
	}
	if s.Method == "resources/list" { // the concrete resources a read may name (spec 014 AC-6)
		p.mu.Lock()
		if p.listed == nil || p.resFresh {
			p.listed, p.resFresh = map[string]bool{}, false
		}
		for _, r := range m.Root.Get("result").Get("resources").Elems {
			if u := r.Get("uri"); u != nil && u.Kind == jsonrpc.String {
				p.listed[u.Str] = true
			}
		}
		p.mu.Unlock()
		return Forward, m, nil, nil, nil
	}
	f, err := p.Store.Load()
	if err != nil {
		return storeError(m, s, nil, nil, err)
	}
	commandChanged := f.CommandDigest != "" && f.CommandDigest != p.CommandDigest
	if k := kindByList(s.Method); k != nil {
		return p.list(k, m, s, f, commandChanged)
	}
	return p.metadata(m, s, f, commandChanged)
}

// analyze returns the high findings for the decision table and every finding,
// located under prefix, for the audit record.
func (p *Pins) analyze(ch string, v *jsonrpc.Value, ctx *analyzers.Context, key, prefix string) ([]registry.Finding, []Finding) {
	high, all, _ := p.analyzeObs(ch, v, ctx, key, prefix)
	return high, all
}

// analyzeObs also returns the findings in observation-file form.
func (p *Pins) analyzeObs(ch string, v *jsonrpc.Value, ctx *analyzers.Context, key, prefix string) ([]registry.Finding, []Finding, []registry.ObservedFinding) {
	obs := []registry.ObservedFinding{}
	if p.Analyzers == nil {
		return nil, nil, obs
	}
	var high []registry.Finding
	var all []Finding
	for _, f := range p.Analyzers.Analyze(ch, v, ctx, key) {
		all = append(all, fromAnalyzer(f, prefix))
		obs = append(obs, registry.ObservedFinding{Analyzer: f.Analyzer, Rule: f.Rule, Severity: f.Severity.String(), Location: f.Location})
		if f.Severity == analyzers.High {
			high = append(high, registry.Finding{Analyzer: f.Analyzer, Rule: f.Rule, Location: f.Location})
		}
	}
	return high, all, obs
}

// observe applies fn to the observation file; a failure is recorded, never blocking.
func (p *Pins) observe(fn func(*registry.Observed)) []Finding {
	if p.Observed == nil {
		return nil
	}
	err := p.Observed.Update(func(o *registry.Observed) error {
		o.ServerID, o.Command = p.ServerID, p.Command
		fn(o)
		return nil
	})
	if err != nil {
		return []Finding{{Analyzer: "pin", Rule: "pin.observe_error", Severity: "low", Location: err.Error()}}
	}
	return nil
}

func fromAnalyzer(f analyzers.Finding, prefix string) Finding {
	return Finding{Analyzer: f.Analyzer, Rule: f.Rule, Severity: f.Severity.String(), Channel: f.Channel, Location: prefix + f.Location, Excerpt: f.Excerpt}
}

// listingNames returns the tool names of the current listing (the analyzers'
// name index, spec 004).
func (p *Pins) listingNames() []string {
	seen := p.st(toolKind).seen
	names := make([]string, 0, len(seen))
	for n := range seen {
		names = append(names, n)
	}
	slices.Sort(names)
	return names
}

func (p *Pins) event(detail map[string]any) {
	if p.Event != nil {
		p.Event(detail)
	}
}

// storeError fails closed in enforce; warn and learn forward and record it, so
// a damaged store never breaks a session that was promised transparency.
func storeError(m *jsonrpc.Message, s *Session, findings []Finding, controls []string, err error) (Verdict, *jsonrpc.Message, []Finding, []string, error) {
	if s.Mode == "enforce" {
		return Block, nil, findings, controls, err
	}
	return Forward, m, append(findings, Finding{Analyzer: "pin", Rule: "pin.store_error", Severity: "high", Location: err.Error()}), controls, nil
}

func finding(rule, severity string) Finding {
	return Finding{Analyzer: "pin", Rule: rule, Severity: severity}
}

// list handles one listing result page of kind k.
func (p *Pins) list(k *kind, m *jsonrpc.Message, s *Session, f *registry.File, commandChanged bool) (Verdict, *jsonrpc.Message, []Finding, []string, error) {
	result := m.Root.Get("result")
	items := result.Get(k.array)
	if items == nil || items.Kind != jsonrpc.Array { // a lenient client might still read tools out of it
		fs := []Finding{finding("pin.malformed_listing", "medium")}
		if s.Mode == "enforce" {
			if result == nil || result.Kind != jsonrpc.Object {
				return Block, nil, fs, []string{"pin:unapproved"}, nil
			}
			fixed := replace(m, []string{"result"}, setMember(result, k.array, &jsonrpc.Value{Kind: jsonrpc.Array}))
			return Modify, fixed, fs, []string{"pin:unapproved"}, nil
		}
		return Forward, m, fs, nil, nil
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	st := p.st(k)
	if st.hidden == nil || st.fresh { // the first page of a new listing
		st.hidden, st.defs, st.seen, st.dup, st.fresh = map[string]string{}, map[string]*jsonrpc.Value{}, map[string]bool{}, map[string]bool{}, false
		st.view.listingTTL = 0
		st.listing = registry.Listing{Items: map[string]*registry.ObservedItem{}}
	}
	hint := normalizeTTL(result.Get("ttlMs"))
	if hint > 0 && (st.view.listingTTL == 0 || hint < st.view.listingTTL) {
		st.view.listingTTL = hint // AC-16: the smallest valid value across pages
	}
	st.view.at, st.view.ttl, st.view.event = p.Now(), st.view.listingTTL, false
	if s.Detail == nil {
		s.Detail = map[string]any{}
	}
	s.Detail["ttlMs"], s.Detail["cacheScope"], s.Detail["ttl_hint_ms"] = raw(result.Get("ttlMs")), raw(result.Get("cacheScope")), hint // AC-18
	if k != toolKind {
		s.Detail["kind"] = k.name // spec 014 AC-4
	}
	for _, t := range items.Elems { // AC-1a, within and across pages
		if n := t.Get(k.key); n != nil && n.Kind == jsonrpc.String {
			if st.seen[n.Str] {
				st.dup[n.Str] = true
			}
			st.seen[n.Str] = true
		}
	}
	dup := st.dup
	actx := &analyzers.Context{Tools: p.listingNames()} // one name index per page
	var findings []Finding
	var controls []string
	var kept []*jsonrpc.Value
	var approvals []func(*registry.File)
	var events []map[string]any
	for _, t := range items.Elems {
		name := ""
		if n := t.Get(k.key); n != nil && n.Kind == jsonrpc.String {
			name = n.Str
		}
		pin := k.pins(f)[name]
		var exclude []string
		if pin != nil {
			exclude = pin.ExcludeFields
			if old, ok := st.exclude[name]; ok && !slices.Equal(old, exclude) {
				p.event(map[string]any{k.name: name, "change": "exclude_fields", "old": old, "new": exclude})
			}
			if st.exclude == nil {
				st.exclude = map[string][]string{}
			}
			st.exclude[name] = slices.Clone(exclude)
		}
		fp := registry.Tool(t, exclude) // prompts and templates have no exclude_fields: the whole object (spec 014 AC-1)
		actx.Self = name
		high, af, obs := p.analyzeObs(k.channel, t, actx, fp, "/"+k.array+"/"+escapePtr(name))
		findings = append(findings, af...)
		if name != "" {
			st.listing.Names = append(st.listing.Names, name)
			st.listing.Items[name] = &registry.ObservedItem{Fingerprint: fp, Snapshot: jsonrpc.Serialize(t), Findings: obs}
		}
		dec := registry.Decide(s.Mode, registry.Item{Pin: pin, Fingerprint: fp, Duplicate: dup[name], CommandChanged: commandChanged, High: high})
		for _, r := range dec.Findings {
			findings = append(findings, Finding{Analyzer: "pin", Rule: r, Severity: "medium", Location: "/" + k.array + "/" + name})
		}
		controls = append(controls, dec.Controls...)
		if dec.Pin && name != "" { // a nameless tool is never pinned (and stays hidden in enforce)
			snap := json.RawMessage(jsonrpc.Serialize(t))
			approvals = append(approvals, func(f *registry.File) { registry.ApproveIn(k.pins(f), name, fp, snap, nil, p.Now()) })
			events = append(events, map[string]any{k.name: name, "change": "approved", "fingerprint": fp})
		}
		if dec.Visible {
			kept = append(kept, t)
		}
		st.hidden[name], st.defs[name] = "", t
		if !dec.Visible {
			st.hidden[name] = "pin:unapproved"
			if len(dec.Controls) > 0 {
				st.hidden[name] = dec.Controls[0]
			}
		}
	}
	for n := range dup { // later copies are hidden, and requests for the key are refused (AC-1a)
		st.hidden[n] = "pin:duplicate_name"
	}
	if result.Get("nextCursor") == nil { // a complete listing replaces the observed set (spec 005 AC-1)
		st.listing.Duplicate = dup
		l := st.listing
		findings = append(findings, p.observe(func(o *registry.Observed) { k.observe(o, l, p.Now()) })...)
	}
	if len(approvals) > 0 {
		if err := p.Store.Update(func(f *registry.File) error {
			f.ServerID, f.CommandDigest = p.ServerID, p.CommandDigest
			for _, a := range approvals {
				a(f)
			}
			return nil
		}); err != nil {
			return storeError(m, s, findings, dedupe(controls), err)
		}
		for _, e := range events {
			p.event(e)
		}
	}
	if len(kept) == len(items.Elems) {
		return Forward, m, findings, dedupe(controls), nil
	}
	return Modify, replace(m, []string{"result", k.array}, &jsonrpc.Value{Kind: jsonrpc.Array, Elems: kept}), findings, dedupe(controls), nil
}

// call blocks a guarded request (tools/call) for an item that the latest
// listing did not allow (AC-12): hidden, unapproved, changed, rejected,
// duplicated or unknown. A stale view is re-checked first (AC-17, AC-17a).
func (p *Pins) call(ctx context.Context, k *kind, m *jsonrpc.Message, s *Session) (Verdict, *jsonrpc.Message, []Finding, []string, error) {
	if s.Mode != "enforce" {
		return Forward, m, nil, nil, nil
	}
	field := k.key
	if k == templateKind {
		field = "uri"
	}
	name := ""
	if n := m.Root.Get("params").Get(field); n != nil && n.Kind == jsonrpc.String {
		name = n.Str
	}
	block := func(rule, control string) (Verdict, *jsonrpc.Message, []Finding, []string, error) {
		if k != toolKind {
			if s.Detail == nil {
				s.Detail = map[string]any{}
			}
			s.Detail["kind"] = k.name // spec 014 AC-4
		}
		line := jsonrpc.ErrorResponse(m.ID, -32602, k.unknown+name, nil)
		if k == templateKind { // 2026-07-28 server/resources; -32002 under 2025-11-25
			code, data := -32602, &jsonrpc.Value{Kind: jsonrpc.Object, Members: []jsonrpc.Member{{Name: "uri", Value: &jsonrpc.Value{Kind: jsonrpc.String, Str: name}}}}
			if s.Revision != "2026-07-28" {
				code = -32002
			}
			line = jsonrpc.ErrorResponse(m.ID, code, "Resource not found", data)
		}
		reply, err := jsonrpc.Parse(line, 8)
		return Block, reply, []Finding{finding(rule, "medium")}, []string{control}, err
	}
	p.mu.Lock()
	stale, allowed := false, false
	if k.capability == "" || p.caps[k.capability] { // never stale for a server without the capability (spec 014 AC-7)
		stale, allowed = p.st(k).view.check(p.Now(), p.MaxAge, p.MinAge)
	}
	gw := p.gw
	p.mu.Unlock()
	if stale {
		if !allowed {
			return block("pin.recheck_pending", "pin:recheck_pending")
		}
		if gw == nil {
			return block("pin.recheck_failed", "pin:recheck_failed") // no way to re-check: fail closed
		}
		if err := p.recheck(ctx, k, gw, m, s); err != nil {
			p.mu.Lock() // stale again, possibly half-applied: retry on the event tier (1 s), not after min_age
			st := p.st(k)
			st.view.event, st.view.lastEvent = true, p.Now()
			p.mu.Unlock()
			return block("pin.recheck_failed", "pin:recheck_failed")
		}
	}
	p.mu.Lock()
	control, listed := p.st(k).hidden[name]
	if k == templateKind {
		control, listed = p.readControl(name), true
	}
	p.mu.Unlock()
	if listed && control == "" {
		return Forward, m, nil, nil, nil
	}
	if !listed {
		return block("pin.hidden_call", "pin:unapproved") // unknown to the latest listing
	}
	rule := "pin.hidden_call"
	if strings.HasPrefix(control, "pin:") {
		rule = "pin." + strings.TrimPrefix(control, "pin:")
	}
	return block(rule, control)
}

// readControl decides a resources/read of uri (spec 014 AC-6; callers hold
// p.mu): a listed resource or an exact Level 1 match of a visible template is
// allowed; otherwise the control of the first hidden template, in key order,
// that claims it (a prefix match beyond Level 1). A URI no listing covers is
// allowed, since servers may serve URIs they never list.
func (p *Pins) readControl(uri string) string {
	if p.listed[uri] {
		return ""
	}
	st := p.st(templateKind)
	keys := make([]string, 0, len(st.hidden))
	for t, c := range st.hidden {
		if c == "" {
			if re := uritmpl.Level1(t); re != nil && re.MatchString(uri) {
				return ""
			}
			continue
		}
		keys = append(keys, t)
	}
	slices.Sort(keys)
	for _, t := range keys {
		if uritmpl.Claims(t, uri) {
			return st.hidden[t]
		}
	}
	return ""
}

// recheck fetches the whole listing of kind k itself (AC-15a–c) and applies it to the view.
func (p *Pins) recheck(ctx context.Context, k *kind, gw Gateway, trigger *jsonrpc.Message, s *Session) error {
	ctx, cancel := context.WithTimeout(ctx, p.timeout()) // one deadline for the whole re-check (AC-15b)
	defer cancel()
	var pages []*jsonrpc.Message // fetched and checked in full before any is applied
	cursor, total := (*jsonrpc.Value)(nil), 0
	for {
		if len(pages) == 100 {
			return errors.New("re-check: more than 100 pages")
		}
		var members []jsonrpc.Member
		if cursor != nil {
			members = append(members, jsonrpc.Member{Name: "cursor", Value: cursor})
		}
		if meta := ownMeta(trigger, s); meta != nil {
			members = append(members, jsonrpc.Member{Name: "_meta", Value: meta})
		}
		resp, err := p.request(ctx, gw, k.list, &jsonrpc.Value{Kind: jsonrpc.Object, Members: members})
		if errors.Is(err, errMethodNotFound) && k == templateKind && cursor == nil {
			// The resources capability doesn't promise resources/templates/list:
			// a server without it has no templates (spec 014 AC-6).
			resp, _ = jsonrpc.Parse([]byte(`{"jsonrpc":"2.0","id":0,"result":{"resourceTemplates":[]}}`), 8)
			err = nil
		}
		if err != nil {
			return err
		}
		if items := resp.Root.Get("result").Get(k.array); items == nil || items.Kind != jsonrpc.Array {
			return errors.New("re-check: a page has no " + k.array + " array")
		}
		if total += len(jsonrpc.Serialize(resp.Root)); total > 16<<20 {
			return errors.New("re-check: more than 16 MiB")
		}
		pages = append(pages, resp)
		if cursor = resp.Root.Get("result").Get("nextCursor"); cursor == nil {
			break
		}
	}
	f, err := p.Store.Load()
	if err != nil {
		return err
	}
	commandChanged := f.CommandDigest != "" && f.CommandDigest != p.CommandDigest
	p.mu.Lock()
	p.st(k).fresh = true
	p.mu.Unlock()
	var controls []string
	for _, resp := range pages {
		_, _, _, cs, err := p.list(k, resp, &Session{Mode: s.Mode, Revision: s.Revision, Method: k.list}, f, commandChanged)
		if err != nil {
			return err
		}
		controls = append(controls, cs...)
	}
	p.event(map[string]any{"change": "recheck", "pages": len(pages), "controls": dedupe(controls)}) // an audit trail for the whole listing
	return nil
}

func (p *Pins) timeout() time.Duration {
	if p.Timeout == 0 {
		return 10 * time.Second
	}
	return p.Timeout
}

// request sends a gateway-originated request; an error response counts as a
// failure (AC-15b). The caller sets the deadline.
func (p *Pins) request(ctx context.Context, gw Gateway, method string, params *jsonrpc.Value) (*jsonrpc.Message, error) {
	resp, err := gw.Request(ctx, method, params)
	if err != nil {
		return nil, err
	}
	if resp.Root.Get("result") == nil {
		if c := resp.Root.Get("error").Get("code"); c != nil && string(jsonrpc.Serialize(c)) == "-32601" {
			return nil, fmt.Errorf("%s: %w", method, errMethodNotFound)
		}
		return nil, errors.New(method + ": error response")
	}
	return resp, nil
}

// errMethodNotFound is a JSON-RPC -32601 answer to a gateway-originated request.
var errMethodNotFound = errors.New("method not found")

// ownMeta copies the protocol version and client capabilities from the client
// request that triggered a gateway-originated request (AC-15a, 2026-07-28).
func ownMeta(trigger *jsonrpc.Message, s *Session) *jsonrpc.Value {
	if s.Revision != "2026-07-28" {
		return nil
	}
	meta := trigger.Root.Get("params").Get("_meta")
	out := &jsonrpc.Value{Kind: jsonrpc.Object}
	for _, k := range []string{"io.modelcontextprotocol/protocolVersion", "io.modelcontextprotocol/clientCapabilities"} {
		if v := meta.Get(k); v != nil {
			out.Members = append(out.Members, jsonrpc.Member{Name: k, Value: v})
		}
	}
	return out
}

// ownDiscover sends Bulwark's own server/discover before the first modern
// request that is not one (AC-15), once per process, and applies AC-2, AC-13
// and AC-14 to the result, which is consumed, never forwarded.
func (p *Pins) ownDiscover(ctx context.Context, m *jsonrpc.Message, s *Session) ([]Finding, []string) {
	p.mu.Lock()
	done, gw := p.discover, p.gw
	if s.Revision == "2026-07-28" || s.Revision == "2025-11-25" {
		p.discover = true // decided by the first request with a known revision
	}
	p.mu.Unlock()
	if done || gw == nil || s.Revision != "2026-07-28" || m.Method == "server/discover" {
		return nil, nil
	}
	f, err := p.Store.Load()
	if err != nil {
		return []Finding{finding("pin.discover_failed", "medium")}, nil
	}
	commandChanged := f.CommandDigest != "" && f.CommandDigest != p.CommandDigest
	ctx, cancel := context.WithTimeout(ctx, p.timeout())
	defer cancel()
	resp, err := p.request(ctx, gw, "server/discover", &jsonrpc.Value{Kind: jsonrpc.Object, Members: []jsonrpc.Member{{Name: "_meta", Value: ownMeta(m, s)}}})
	if err != nil { // treated as unapproved; the gateway continues (AC-15b)
		if s.Mode == "warn" || s.Mode == "enforce" {
			return []Finding{finding("pin.discover_failed", "medium"), {Analyzer: "pin", Rule: "pin.unapproved", Severity: "medium", Location: "/metadata"}}, []string{"pin:unapproved"}
		}
		return []Finding{finding("pin.discover_failed", "medium")}, nil
	}
	_, _, findings, controls, _ := p.metadata(resp, &Session{Mode: s.Mode, Revision: s.Revision, Method: "server/discover"}, f, commandChanged)
	return findings, controls
}

// MarkStale marks the tool view stale on the event tier, for a
// notifications/tools/list_changed (AC-16a).
func (p *Pins) MarkStale() { p.MarkStaleFor(toolKind.changed) }

// MarkStaleFor marks stale, on the event tier, the view of the kind whose
// list_changed method is given (spec 014 AC-7; wired to
// RateLimit.OnListChanged). A kind whose capability the server lacks is never
// re-checked, whatever its view says (see call).
func (p *Pins) MarkStaleFor(method string) {
	if k := kindByChange(method); k != nil {
		p.mu.Lock()
		p.st(k).view.event = true
		p.mu.Unlock()
	}
}

// view is the gateway's knowledge of the server's tools (AC-16a, AC-17).
type view struct {
	at         time.Time // last listing page applied; zero: never
	ttl        int64     // normalized ttlMs hint of that listing; 0: none
	listingTTL int64
	event      bool // a list_changed or store change since
	lastEvent  time.Time
	lastAge    time.Time
}

// check reports whether the view is stale and whether a re-check is allowed
// now; an allowed re-check is counted against its tier's rate limit.
func (v *view) check(now time.Time, maxAge, minAge time.Duration) (stale, allowed bool) {
	threshold := maxAge
	if v.ttl > 0 {
		threshold = max(min(time.Duration(v.ttl)*time.Millisecond, maxAge), minAge)
	}
	byEvent := v.event || v.at.IsZero()
	byAge := !byEvent && (now.Sub(v.at) > threshold || (maxAge == 0 && minAge == 0))
	switch {
	case byEvent && now.Sub(v.lastEvent) >= time.Second:
		v.lastEvent = now
		return true, true
	case byAge && now.Sub(v.lastAge) >= minAge:
		v.lastAge = now
		return true, true
	}
	return byEvent || byAge, false
}

// normalizeTTL returns a ttlMs hint in milliseconds, or 0 for no hint: missing,
// not a positive integer, not finite, or above 2^31 (AC-16).
func normalizeTTL(v *jsonrpc.Value) int64 {
	if v == nil || v.Kind != jsonrpc.Number {
		return 0
	}
	f, err := strconv.ParseFloat(v.Num, 64)
	if err != nil || math.IsInf(f, 0) || f != math.Trunc(f) || f <= 0 || f > 1<<31 {
		return 0
	}
	return int64(f)
}

// raw returns a JSON value for an audit detail field, or nil.
func raw(v *jsonrpc.Value) any {
	if v == nil {
		return nil
	}
	return json.RawMessage(jsonrpc.Serialize(v))
}

// metadata handles a server/discover or initialize result (AC-2, AC-13).
func (p *Pins) metadata(m *jsonrpc.Message, s *Session, f *registry.File, commandChanged bool) (Verdict, *jsonrpc.Message, []Finding, []string, error) {
	result := m.Root.Get("result")
	p.mu.Lock()
	p.caps = map[string]bool{}
	if c := result.Get("capabilities"); c != nil && c.Kind == jsonrpc.Object {
		for _, m := range c.Members {
			p.caps[m.Name] = true
		}
	}
	p.mu.Unlock()
	fp := registry.Metadata(result)
	high, findings, obs := p.analyzeObs("CH-2", result, nil, fp, "/metadata")
	findings = append(findings, p.observe(func(o *registry.Observed) {
		first := p.Now().UTC().Format(time.RFC3339)
		if o.Metadata != nil && o.Metadata.FirstSeen != "" {
			first = o.Metadata.FirstSeen
		}
		o.Metadata = &registry.ObservedItem{Fingerprint: fp, Snapshot: jsonrpc.Serialize(result), FirstSeen: first, Findings: obs}
	})...)
	dec := registry.Decide(s.Mode, registry.Item{Pin: f.Metadata, Fingerprint: fp, CommandChanged: commandChanged, High: high})
	for _, r := range dec.Findings {
		findings = append(findings, Finding{Analyzer: "pin", Rule: r, Severity: "medium", Location: "/metadata"})
	}
	if dec.Pin {
		snap := json.RawMessage(jsonrpc.Serialize(result))
		if err := p.Store.Update(func(f *registry.File) error {
			f.ServerID, f.CommandDigest = p.ServerID, p.CommandDigest
			if f.Metadata == nil {
				f.Metadata = &registry.Pin{ExcludeFields: []string{}, FindingsAtApproval: []registry.Finding{}}
			}
			f.Metadata.Fingerprint, f.Metadata.Snapshot, f.Metadata.Status = fp, snap, "approved"
			f.Metadata.ApprovedAt = p.Now().UTC().Format(time.RFC3339)
			return nil
		}); err != nil {
			return storeError(m, s, findings, dec.Controls, err)
		}
		p.event(map[string]any{"metadata": true, "change": "approved", "fingerprint": fp})
	}
	if dec.Visible {
		return Forward, m, findings, dec.Controls, nil
	}
	reduced, truncated := reduceMetadata(result)
	if truncated {
		findings = append(findings, finding("pin.metadata_truncated", "low"))
	}
	return Modify, replace(m, []string{"result"}, reduced), findings, dec.Controls, nil
}

// reduceMetadata keeps only what AC-13 allows: the version fields,
// capabilities, the volatile hints, and serverInfo name and version (128 chars).
func reduceMetadata(r *jsonrpc.Value) (*jsonrpc.Value, bool) {
	keep := map[string]bool{"supportedVersions": true, "protocolVersion": true, "capabilities": true, "ttlMs": true, "cacheScope": true, "resultType": true}
	out := &jsonrpc.Value{Kind: jsonrpc.Object}
	truncated := false
	info := func(v *jsonrpc.Value) *jsonrpc.Value {
		o := &jsonrpc.Value{Kind: jsonrpc.Object}
		for _, k := range []string{"name", "version"} {
			if s := v.Get(k); s != nil && s.Kind == jsonrpc.String {
				str := s.Str
				if r := []rune(str); len(r) > 128 {
					str, truncated = string(r[:128]), true
				}
				o.Members = append(o.Members, jsonrpc.Member{Name: k, Value: &jsonrpc.Value{Kind: jsonrpc.String, Str: str}})
			}
		}
		return o
	}
	for _, m := range r.Members {
		switch {
		case keep[m.Name]:
			out.Members = append(out.Members, m)
		case m.Name == "serverInfo": // 2025-11-25
			out.Members = append(out.Members, jsonrpc.Member{Name: m.Name, Value: info(m.Value)})
		case m.Name == "_meta": // 2026-07-28: serverInfo lives in _meta
			if si := m.Value.Get("io.modelcontextprotocol/serverInfo"); si != nil {
				out.Members = append(out.Members, jsonrpc.Member{Name: "_meta", Value: &jsonrpc.Value{Kind: jsonrpc.Object,
					Members: []jsonrpc.Member{{Name: "io.modelcontextprotocol/serverInfo", Value: info(si)}}}})
			}
		}
	}
	return out, truncated
}

// replace returns a copy of m with the value at path replaced.
func replace(m *jsonrpc.Message, path []string, v *jsonrpc.Value) *jsonrpc.Message {
	cp := *m
	cp.Root = set(m.Root, path, v)
	return &cp
}

// setMember returns a copy of object o with member k set to v.
func setMember(o *jsonrpc.Value, k string, v *jsonrpc.Value) *jsonrpc.Value {
	if o.Get(k) != nil {
		return set(o, []string{k}, v)
	}
	cp := *o
	cp.Members = append(append([]jsonrpc.Member(nil), o.Members...), jsonrpc.Member{Name: k, Value: v})
	return &cp
}

func set(o *jsonrpc.Value, path []string, v *jsonrpc.Value) *jsonrpc.Value {
	if len(path) == 0 {
		return v
	}
	cp := *o
	cp.Members = make([]jsonrpc.Member, len(o.Members))
	copy(cp.Members, o.Members)
	for i, m := range cp.Members {
		if m.Name == path[0] {
			cp.Members[i].Value = set(m.Value, path[1:], v)
		}
	}
	return &cp
}

func escapePtr(k string) string { return strings.NewReplacer("~", "~0", "/", "~1").Replace(k) }

func dedupe(s []string) []string {
	seen := map[string]bool{}
	var out []string
	for _, x := range s {
		if !seen[x] {
			seen[x] = true
			out = append(out, x)
		}
	}
	return out
}

// Attach gives the interceptor the gateway for its own requests (AC-15, AC-17).
// Without it, Bulwark sends no discover and no re-check.
func (p *Pins) Attach(gw Gateway) {
	p.mu.Lock()
	p.gw = gw
	p.mu.Unlock()
}

// Watch re-reads the pin store whenever its identity changes (checked every
// interval), and sends notifications/tools/list_changed when an approval makes
// a hidden tool visible (AC-14a). Under 2026-07-28 it is sent only on an open
// subscriptions/listen stream, tagged with that stream's id. It returns when ctx ends.
func (p *Pins) Watch(ctx context.Context, gw Gateway, interval time.Duration) {
	last, _ := p.Store.Identity()
	t := time.NewTicker(interval)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
		id, _ := p.Store.Identity()
		if id == last {
			continue
		}
		last = id
		p.mu.Lock()
		for _, k := range kinds {
			p.st(k).view.event = true // AC-16a: by event
		}
		p.mu.Unlock()
		for _, line := range p.revealed() {
			gw.Notify(line)
		}
	}
}

// revealed re-decides the hidden items of each kind's latest listing against
// the store and returns the list_changed lines to send.
func (p *Pins) revealed() [][]byte {
	f, err := p.Store.Load()
	if err != nil {
		return nil // an unreadable store reveals nothing
	}
	commandChanged := f.CommandDigest != "" && f.CommandDigest != p.CommandDigest
	p.mu.Lock()
	defer p.mu.Unlock()
	var lines [][]byte
	actx := &analyzers.Context{Tools: p.listingNames()}
	for _, k := range kinds {
		st, changed := p.st(k), false
		for name, t := range st.defs {
			if c := st.hidden[name]; c == "" || c == "pin:duplicate_name" {
				continue
			}
			pin := k.pins(f)[name]
			var exclude []string
			if pin != nil {
				exclude = pin.ExcludeFields
			}
			fp := registry.Tool(t, exclude)
			actx.Self = name
			high, _ := p.analyze(k.channel, t, actx, fp, "")
			if registry.Decide(p.mode, registry.Item{Pin: pin, Fingerprint: fp, CommandChanged: commandChanged, High: high}).Visible {
				st.hidden[name], changed = "", true
			}
		}
		switch {
		case !changed:
		case p.revision == "2026-07-28" && st.listen == nil:
		case p.revision == "2026-07-28":
			lines = append(lines, []byte(`{"jsonrpc":"2.0","method":"`+k.changed+`","params":{"_meta":{"io.modelcontextprotocol/subscriptionId":`+string(jsonrpc.Serialize(st.listen))+`}}}`))
		default:
			lines = append(lines, []byte(`{"jsonrpc":"2.0","method":"`+k.changed+`"}`))
		}
	}
	return lines
}
