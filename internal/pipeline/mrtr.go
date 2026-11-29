package pipeline

import (
	"context"
	"slices"
	"sort"
	"sync"

	"github.com/1337-llama/robust-mcp-bulwark/internal/jsonrpc"
	"github.com/1337-llama/robust-mcp-bulwark/internal/mrtr"
)

// MRTR records input_required results and checks retries against them (spec 006
// AC-13 to AC-16, DESIGN.md §5.7). It runs before the pin check and the policy.
type MRTR struct {
	Table   *mrtr.Table
	Enforce bool                        // mrtr.mode: enforce (otherwise audit)
	Event   func(detail map[string]any) // writes an mrtr_input_required audit record

	mu      sync.Mutex
	pending map[string][2]string // request id -> method, target
	order   []string             // insertion order, so the oldest entry is evicted when full
}

func (*MRTR) Name() string { return "mrtr" }

var mrtrMethods = map[string]bool{"tools/call": true, "prompts/get": true, "resources/read": true}

func target(method string, params *jsonrpc.Value) string {
	k := "name"
	if method == "resources/read" {
		k = "uri"
	}
	if v := params.Get(k); v != nil && v.Kind == jsonrpc.String {
		return v.Str
	}
	return ""
}

func (r *MRTR) Match(m *jsonrpc.Message, d Direction, s *Session) bool {
	if d == ClientToServer {
		return m.Kind == jsonrpc.Request && mrtrMethods[m.Method]
	}
	return m.Kind == jsonrpc.Response && mrtrMethods[s.Method]
}

func (r *MRTR) Handle(_ context.Context, m *jsonrpc.Message, d Direction, s *Session) (Verdict, *jsonrpc.Message, []Finding, []string, error) {
	r.mu.Lock()
	if r.pending == nil {
		r.pending = map[string][2]string{}
	}
	id := string(jsonrpc.Serialize(m.ID))
	if d == ServerToClient {
		req, ok := r.pending[id]
		delete(r.pending, id)
		if ok {
			r.order = slices.DeleteFunc(r.order, func(x string) bool { return x == id })
		}
		r.mu.Unlock()
		res := m.Root.Get("result")
		if rt := res.Get("resultType"); ok && s.Revision == "2026-07-28" && rt != nil && rt.Kind == jsonrpc.String && rt.Str == "input_required" {
			e := mrtr.Entry{Method: req[0], Target: req[1], Keys: map[string]bool{}}
			var keys []string
			if ir := res.Get("inputRequests"); ir != nil && ir.Kind == jsonrpc.Object {
				for _, mem := range ir.Members {
					e.Keys[mem.Name] = true
					keys = append(keys, mem.Name)
				}
			}
			if st := res.Get("requestState"); st != nil && st.Kind == jsonrpc.String {
				v := st.Str
				e.State = &v
			}
			r.Table.Record(e)
			if r.Event != nil {
				r.Event(map[string]any{"method": e.Method, "target": e.Target, "keys": keys, "has_request_state": e.State != nil})
			}
		}
		return Forward, m, nil, nil, nil // forwarded unchanged (AC-13)
	}
	params := m.Root.Get("params")
	if _, ok := r.pending[id]; !ok {
		r.order = append(r.order, id)
	}
	r.pending[id] = [2]string{m.Method, target(m.Method, params)}
	for len(r.order) > 256 { // a request blocked later, or never answered, can't pin a slot forever
		delete(r.pending, r.order[0])
		r.order = r.order[1:]
	}
	r.mu.Unlock()
	responses, state := params.Get("inputResponses"), params.Get("requestState")
	if responses == nil && state == nil {
		return Forward, m, nil, nil, nil
	}
	var st *string
	if state != nil && state.Kind == jsonrpc.String {
		v := state.Str
		st = &v
	}
	var keys []string
	if responses != nil && responses.Kind == jsonrpc.Object {
		for _, mem := range responses.Members {
			keys = append(keys, mem.Name)
		}
	}
	sort.Strings(keys)
	control := ""
	if e, ok := r.Table.Match(m.Method, target(m.Method, params), st, keys); !ok {
		control = "mrtr:unmatched_retry"
	} else {
		for _, k := range keys {
			if !e.Keys[k] {
				control = "mrtr:unsolicited_response"
			}
		}
	}
	if control == "" {
		return Forward, m, nil, nil, nil // continues to the pin check and the policy, as a retry (AC-16)
	}
	f := []Finding{{Analyzer: "mrtr", Rule: control[len("mrtr:"):], Severity: "high", Location: "/params/inputResponses"}}
	if !r.Enforce {
		return Forward, m, f, nil, nil // audit: a finding, not a control (AC-19a)
	}
	if s.Mode != "enforce" {
		return Forward, m, f, []string{control}, nil
	}
	reply, err := blockReply(m, control, s.Revision)
	return Block, reply, f, []string{control}, err
}

// blockReply is the DESIGN.md §6.6 block form: a tool result for tools/call,
// JSON-RPC error -32011 for prompts/get and resources/read.
// Under 2026-07-28 the result carries resultType "complete".
func blockReply(m *jsonrpc.Message, control, revision string) (*jsonrpc.Message, error) {
	if m.Method == "tools/call" {
		text := `Blocked by MCP Bulwark (` + control + `). The call was not sent to the server.`
		res := &jsonrpc.Value{Kind: jsonrpc.Object, Members: []jsonrpc.Member{
			{Name: "content", Value: &jsonrpc.Value{Kind: jsonrpc.Array, Elems: []*jsonrpc.Value{{Kind: jsonrpc.Object, Members: []jsonrpc.Member{
				{Name: "type", Value: &jsonrpc.Value{Kind: jsonrpc.String, Str: "text"}},
				{Name: "text", Value: &jsonrpc.Value{Kind: jsonrpc.String, Str: text}}}}}}},
			{Name: "isError", Value: &jsonrpc.Value{Kind: jsonrpc.Bool, Bool: true}}}}
		if revision == "2026-07-28" {
			res.Members = append(res.Members, jsonrpc.Member{Name: "resultType", Value: &jsonrpc.Value{Kind: jsonrpc.String, Str: "complete"}})
		}
		root := &jsonrpc.Value{Kind: jsonrpc.Object, Members: []jsonrpc.Member{
			{Name: "jsonrpc", Value: &jsonrpc.Value{Kind: jsonrpc.String, Str: "2.0"}}, {Name: "id", Value: m.ID}, {Name: "result", Value: res}}}
		return jsonrpc.Parse(jsonrpc.Serialize(root), 64)
	}
	return jsonrpc.Parse(jsonrpc.ErrorResponse(m.ID, -32011, "Blocked by MCP Bulwark ("+control+")", nil), 64)
}
