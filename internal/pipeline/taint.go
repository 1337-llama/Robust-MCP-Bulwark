package pipeline

import (
	"context"
	"slices"
	"sync"

	"github.com/1337-llama/robust-mcp-bulwark/internal/jsonrpc"
	"github.com/1337-llama/robust-mcp-bulwark/internal/taint"
	"github.com/1337-llama/robust-mcp-bulwark/internal/termsafe"
)

// tainted lists the requests whose responses carry their item's labels and
// whose calls the trifecta check covers (spec 010 AC-4, AC-6).
var tainted = map[string]string{"tools/call": "name", "prompts/get": "name", "resources/read": "uri"}

// maxWarned bounds the URIs remembered for the once-per-URI warning.
const maxWarned = 256

// Taint tracks the session taint set and blocks egress sinks once it holds
// both private and untrusted (DESIGN.md §5.12, spec 010). It runs last in the
// chain, so it only sees requests and responses Bulwark forwards (AC-7).
type Taint struct {
	Set    *taint.Set // shared by every server of the process (AC-3)
	Labels taint.Labels
	Max    int                                                     // pending entries kept (limits.max_outstanding_requests)
	Event  func(event string, id *jsonrpc.Value, d map[string]any) // writes a record to this server's stream
	Warn   func(string)                                            // one bulwark: warning: line

	mu      sync.Mutex
	pending map[string]pend // request id -> the forwarded call's item and labels
	warned  map[string]bool
}

type pend struct {
	item   string
	labels []string
}

func (*Taint) Name() string { return "taint" }

func (x *Taint) Match(m *jsonrpc.Message, d Direction, s *Session) bool {
	if d == ClientToServer {
		return m.Kind == jsonrpc.Request && tainted[m.Method] != ""
	}
	return m.Kind == jsonrpc.Response && tainted[s.Method] != ""
}

func (x *Taint) Handle(_ context.Context, m *jsonrpc.Message, d Direction, s *Session) (Verdict, *jsonrpc.Message, []Finding, []string, error) {
	if d == ServerToClient {
		x.grow(m, s.Method)
		return Forward, m, nil, nil, nil
	}
	item := ""
	if v := m.Root.Get("params").Get(tainted[m.Method]); v != nil && v.Kind == jsonrpc.String {
		item = v.Str
	}
	labels, note := x.Labels.For(m.Method, item)
	switch note {
	case taint.Unmatched:
		x.unmatched(m, item)
	case taint.Ambiguous:
		if x.Event != nil {
			x.Event("taint.ambiguous_uri", m.ID, map[string]any{"uri": item, "labels": labels})
		}
	}
	if slices.Contains(labels, taint.EgressSink) && x.Set.Has(taint.Private) && x.Set.Has(taint.Untrusted) {
		f := []Finding{{Analyzer: "taint", Rule: "taint.trifecta", Severity: "high", Location: item}}
		if s.Mode == "enforce" {
			reply, err := blockReply(m, "taint:trifecta", s.Revision)
			return Block, reply, f, []string{"taint:trifecta"}, err
		}
		x.track(m, item, labels)
		return Forward, m, f, []string{"taint:trifecta"}, nil
	}
	if s.Ask == nil { // a call the broker answers itself gets no upstream response (spec 011)
		x.track(m, item, labels)
	}
	return Forward, m, nil, nil, nil
}

// track remembers a forwarded call until its response. If the map is full,
// one entry goes: its response then counts as private and untrusted (fail safe).
func (x *Taint) track(m *jsonrpc.Message, item string, labels []string) {
	x.mu.Lock()
	defer x.mu.Unlock()
	if x.pending == nil {
		x.pending = map[string]pend{}
	}
	if len(x.pending) >= max(x.Max, 1) {
		for k := range x.pending {
			delete(x.pending, k)
			break
		}
	}
	x.pending[idKey(m.ID)] = pend{item, labels}
}

// grow adds the labels of the call this response answers, before the
// response is written to the client (AC-4).
func (x *Taint) grow(m *jsonrpc.Message, method string) {
	x.mu.Lock()
	p, ok := x.pending[idKey(m.ID)]
	delete(x.pending, idKey(m.ID))
	x.mu.Unlock()
	if !ok { // unknown or evicted (a live call may have been dropped): assume the worst
		p = pend{labels: []string{taint.PrivateSource, taint.UntrustedSource}}
	}
	for _, lt := range [][2]string{{taint.PrivateSource, taint.Private}, {taint.UntrustedSource, taint.Untrusted}} { // fixed order: records are deterministic
		label, t := lt[0], lt[1]
		if slices.Contains(p.labels, label) && x.Set.Add(t) && x.Event != nil {
			x.Event("taint", m.ID, map[string]any{"label": t, "method": method, "item": p.item})
		}
	}
}

func (x *Taint) unmatched(m *jsonrpc.Message, uri string) {
	if x.Event != nil {
		x.Event("taint.unmatched_uri", m.ID, map[string]any{"uri": uri})
	}
	x.mu.Lock()
	first := !x.warned[uri] && len(x.warned) < maxWarned
	if first {
		if x.warned == nil {
			x.warned = map[string]bool{}
		}
		x.warned[uri] = true
	}
	x.mu.Unlock()
	if first && x.Warn != nil {
		x.Warn("taint.unmatched_uri: " + termsafe.String(uri) + " matches no resource label pattern, so it counts as untrusted and an egress sink, not private")
	}
}

func idKey(id *jsonrpc.Value) string { return string(jsonrpc.Serialize(id)) }
