package pipeline

import (
	"context"
	"encoding/json"
	"slices"
	"sync"
	"time"

	"github.com/1337-llama/robust-mcp-bulwark/internal/jsonrpc"
	"github.com/1337-llama/robust-mcp-bulwark/internal/registry"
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
	// High returns the high-severity analyzer findings for a tool or the
	// metadata result (AC-14; the analyzers arrive in spec 004). nil: none.
	High func(v *jsonrpc.Value) []registry.Finding

	mu       sync.Mutex
	mode     string
	revision string
	listen   *jsonrpc.Value            // id of the open subscriptions/listen stream with toolsListChanged (2026-07-28)
	tools    map[string]*jsonrpc.Value // the latest listing's definitions, for re-deciding on a store change (AC-14a)
	exclude  map[string][]string       // last exclude_fields seen per tool (AC-3)
	hidden   map[string]string         // tool name -> "" if callable, else the control that hid it (latest listing)
	seen     []string                  // names in the current (possibly paginated) listing
	fresh    bool                      // a tools/list request without a cursor started a new listing
}

func (*Pins) Name() string { return "pins" }

func (p *Pins) Match(m *jsonrpc.Message, d Direction, s *Session) bool {
	switch {
	case d == ServerToClient && m.Kind == jsonrpc.Response && s.Method == "subscriptions/listen":
		return true // the stream closed
	case d == ServerToClient && m.Kind == jsonrpc.Response && m.Root.Get("result") != nil:
		return s.Method == "tools/list" || s.Method == "server/discover" || s.Method == "initialize"
	case d == ClientToServer && m.Kind == jsonrpc.Request:
		return m.Method == "tools/call" || m.Method == "tools/list" || m.Method == "subscriptions/listen"
	}
	return false
}

func (p *Pins) Handle(_ context.Context, m *jsonrpc.Message, d Direction, s *Session) (Verdict, *jsonrpc.Message, []Finding, []string, error) {
	p.mu.Lock()
	p.mode, p.revision = s.Mode, s.Revision
	switch {
	case d == ClientToServer && m.Method == "subscriptions/listen":
		if v := m.Root.Get("params").Get("notifications").Get("toolsListChanged"); v != nil && v.Kind == jsonrpc.Bool && v.Bool {
			p.listen = m.ID
		}
	case d == ServerToClient && s.Method == "subscriptions/listen":
		if p.listen != nil && string(jsonrpc.Serialize(p.listen)) == string(jsonrpc.Serialize(m.ID)) {
			p.listen = nil
		}
	}
	p.mu.Unlock()
	if m.Method == "subscriptions/listen" || s.Method == "subscriptions/listen" {
		return Forward, m, nil, nil, nil
	}
	if d == ClientToServer && m.Method == "tools/list" {
		if m.Root.Get("params").Get("cursor") == nil {
			p.mu.Lock()
			p.fresh = true
			p.mu.Unlock()
		}
		return Forward, m, nil, nil, nil
	}
	if d == ClientToServer {
		return p.call(m, s)
	}
	f, err := p.Store.Load()
	if err != nil {
		return Block, nil, nil, nil, err // fail closed on an unreadable store
	}
	commandChanged := f.CommandDigest != "" && f.CommandDigest != p.CommandDigest
	switch {
	case s.Method == "tools/list":
		return p.list(m, s, f, commandChanged)
	default:
		return p.metadata(m, s, f, commandChanged)
	}
}

func (p *Pins) high(v *jsonrpc.Value) []registry.Finding {
	if p.High == nil {
		return nil
	}
	return p.High(v)
}

func (p *Pins) event(detail map[string]any) {
	if p.Event != nil {
		p.Event(detail)
	}
}

func finding(rule, severity string) Finding {
	return Finding{Analyzer: "pin", Rule: rule, Severity: severity}
}

// list handles one tools/list result page.
func (p *Pins) list(m *jsonrpc.Message, s *Session, f *registry.File, commandChanged bool) (Verdict, *jsonrpc.Message, []Finding, []string, error) {
	result := m.Root.Get("result")
	tools := result.Get("tools")
	if tools == nil || tools.Kind != jsonrpc.Array {
		return Forward, m, nil, nil, nil
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.hidden == nil || p.fresh { // the first page of a new listing
		p.hidden, p.tools, p.seen, p.fresh = map[string]string{}, map[string]*jsonrpc.Value{}, nil, false
	}
	var names []string
	for _, t := range tools.Elems {
		if n := t.Get("name"); n != nil && n.Kind == jsonrpc.String {
			names = append(names, n.Str)
		}
	}
	p.seen = append(p.seen, names...)
	dup := registry.Duplicates(p.seen)
	var findings []Finding
	var controls []string
	var kept []*jsonrpc.Value
	var approvals []func(*registry.File)
	var events []map[string]any
	for _, t := range tools.Elems {
		name := ""
		if n := t.Get("name"); n != nil && n.Kind == jsonrpc.String {
			name = n.Str
		}
		pin := f.Tools[name]
		var exclude []string
		if pin != nil {
			exclude = pin.ExcludeFields
			if old, ok := p.exclude[name]; ok && !slices.Equal(old, exclude) {
				p.event(map[string]any{"tool": name, "change": "exclude_fields", "old": old, "new": exclude})
			}
			if p.exclude == nil {
				p.exclude = map[string][]string{}
			}
			p.exclude[name] = slices.Clone(exclude)
		}
		fp := registry.Tool(t, exclude)
		dec := registry.Decide(s.Mode, registry.Item{Pin: pin, Fingerprint: fp, Duplicate: dup[name], CommandChanged: commandChanged, High: p.high(t)})
		for _, r := range dec.Findings {
			findings = append(findings, Finding{Analyzer: "pin", Rule: r, Severity: "medium", Location: "/tools/" + name})
		}
		controls = append(controls, dec.Controls...)
		if dec.Pin {
			snap := json.RawMessage(jsonrpc.Serialize(t))
			approvals = append(approvals, func(f *registry.File) { registry.Approve(f, name, fp, snap, nil, p.Now()) })
			events = append(events, map[string]any{"tool": name, "change": "approved", "fingerprint": fp})
		}
		if dec.Visible {
			kept = append(kept, t)
		}
		p.hidden[name], p.tools[name] = "", t
		if !dec.Visible {
			p.hidden[name] = "pin:unapproved"
			if len(dec.Controls) > 0 {
				p.hidden[name] = dec.Controls[0]
			}
		}
	}
	for n := range dup { // a duplicate hides every copy, including ones on earlier pages
		p.hidden[n] = "pin:duplicate_name"
	}
	if len(approvals) > 0 {
		if err := p.Store.Update(func(f *registry.File) error {
			f.SchemaVersion, f.ServerID, f.CommandDigest = 1, p.ServerID, p.CommandDigest
			for _, a := range approvals {
				a(f)
			}
			return nil
		}); err != nil {
			return Block, nil, findings, controls, err
		}
		for _, e := range events {
			p.event(e)
		}
	}
	if len(kept) == len(tools.Elems) {
		return Forward, m, findings, dedupe(controls), nil
	}
	return Modify, replace(m, []string{"result", "tools"}, &jsonrpc.Value{Kind: jsonrpc.Array, Elems: kept}), findings, dedupe(controls), nil
}

// call blocks a tools/call to a tool that the latest listing did not make
// callable (AC-12): hidden, unapproved, changed, rejected, duplicated or unknown.
func (p *Pins) call(m *jsonrpc.Message, s *Session) (Verdict, *jsonrpc.Message, []Finding, []string, error) {
	if s.Mode != "enforce" {
		return Forward, m, nil, nil, nil
	}
	name := ""
	if n := m.Root.Get("params").Get("name"); n != nil && n.Kind == jsonrpc.String {
		name = n.Str
	}
	p.mu.Lock()
	control, listed := p.hidden[name]
	p.mu.Unlock()
	if listed && control == "" {
		return Forward, m, nil, nil, nil
	}
	if !listed {
		control = "pin:unapproved" // unknown to the latest listing
	}
	reply, err := jsonrpc.Parse(jsonrpc.ErrorResponse(m.ID, -32602, "Unknown tool: "+name, nil), 8)
	return Block, reply, []Finding{finding("pin.hidden_call", "medium")}, []string{control}, err
}

// metadata handles a server/discover or initialize result (AC-2, AC-13).
func (p *Pins) metadata(m *jsonrpc.Message, s *Session, f *registry.File, commandChanged bool) (Verdict, *jsonrpc.Message, []Finding, []string, error) {
	result := m.Root.Get("result")
	fp := registry.Metadata(result)
	dec := registry.Decide(s.Mode, registry.Item{Pin: f.Metadata, Fingerprint: fp, CommandChanged: commandChanged, High: p.high(result)})
	var findings []Finding
	for _, r := range dec.Findings {
		findings = append(findings, Finding{Analyzer: "pin", Rule: r, Severity: "medium", Location: "/metadata"})
	}
	if dec.Pin {
		snap := json.RawMessage(jsonrpc.Serialize(result))
		if err := p.Store.Update(func(f *registry.File) error {
			f.SchemaVersion, f.ServerID, f.CommandDigest = 1, p.ServerID, p.CommandDigest
			if f.Metadata == nil {
				f.Metadata = &registry.Pin{ExcludeFields: []string{}, FindingsAtApproval: []registry.Finding{}}
			}
			f.Metadata.Fingerprint, f.Metadata.Snapshot, f.Metadata.Status = fp, snap, "approved"
			f.Metadata.ApprovedAt = p.Now().UTC().Format(time.RFC3339)
			return nil
		}); err != nil {
			return Block, nil, findings, dec.Controls, err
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
		if line := p.revealed(); line != nil {
			gw.Notify(line)
		}
	}
}

// revealed re-decides the hidden tools of the latest listing against the
// store and returns the list_changed line to send, or nil.
func (p *Pins) revealed() []byte {
	f, err := p.Store.Load()
	if err != nil {
		return nil // an unreadable store reveals nothing
	}
	commandChanged := f.CommandDigest != "" && f.CommandDigest != p.CommandDigest
	p.mu.Lock()
	defer p.mu.Unlock()
	changed := false
	for name, t := range p.tools {
		if c := p.hidden[name]; c == "" || c == "pin:duplicate_name" {
			continue
		}
		pin := f.Tools[name]
		var exclude []string
		if pin != nil {
			exclude = pin.ExcludeFields
		}
		if registry.Decide(p.mode, registry.Item{Pin: pin, Fingerprint: registry.Tool(t, exclude), CommandChanged: commandChanged, High: p.high(t)}).Visible {
			p.hidden[name], changed = "", true
		}
	}
	switch {
	case !changed:
		return nil
	case p.revision == "2026-07-28" && p.listen == nil:
		return nil
	case p.revision == "2026-07-28":
		return []byte(`{"jsonrpc":"2.0","method":"notifications/tools/list_changed","params":{"_meta":{"io.modelcontextprotocol/subscriptionId":` + string(jsonrpc.Serialize(p.listen)) + `}}}`)
	}
	return []byte(`{"jsonrpc":"2.0","method":"notifications/tools/list_changed"}`)
}
