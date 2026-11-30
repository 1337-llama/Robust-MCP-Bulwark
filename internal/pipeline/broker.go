package pipeline

import (
	"context"
	"fmt"
	"slices"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/1337-llama/robust-mcp-bulwark/internal/broker"
	"github.com/1337-llama/robust-mcp-bulwark/internal/canon"
	"github.com/1337-llama/robust-mcp-bulwark/internal/jsonrpc"
	"github.com/1337-llama/robust-mcp-bulwark/internal/termsafe"
)

const (
	maxPromptValue = 256     // bytes of one argument value shown in a prompt (spec 011 AC-4)
	maxPrompt      = 4 << 10 // bytes of the whole prompt message (AC-5)
)

// eligible reports whether an ask on this call can be put to the user
// (spec 011 AC-2): enforce, revision 2026-07-28, and a client that declares
// form elicitation (2026-07-28 ClientCapabilities.elicitation: {} or {form}).
func eligible(m *jsonrpc.Message, s *Session) bool {
	if s.Mode != "enforce" || s.Revision != "2026-07-28" {
		return false
	}
	e := m.Root.Get("params").Get("_meta").Get("io.modelcontextprotocol/clientCapabilities").Get("elicitation")
	return e != nil && e.Kind == jsonrpc.Object && (len(e.Members) == 0 || e.Get("form") != nil)
}

// promptMessage is the text the user approves (AC-4): the server, the tool,
// the policies, and every argument key in full with its value cut on its own.
// It reports false when the message would exceed 4 KiB (AC-5).
func promptMessage(server, tool string, policies []string, args *jsonrpc.Value) (string, bool) {
	var b strings.Builder
	fmt.Fprintf(&b, "MCP Bulwark: a policy asks you to approve this call.\nServer: %s\nTool: %s\nPolicies: %s\nArguments:\n",
		termsafe.String(server), termsafe.String(tool), termsafe.String(strings.Join(policies, ", ")))
	var members []jsonrpc.Member
	if args != nil && args.Kind == jsonrpc.Object {
		members = slices.Clone(args.Members)
	}
	slices.SortFunc(members, func(a, b jsonrpc.Member) int { return strings.Compare(a.Name, b.Name) })
	if len(members) == 0 {
		b.WriteString("  (none)\n")
	}
	for _, mem := range members {
		v := mem.Value.Str
		if mem.Value.Kind != jsonrpc.String {
			v = string(canon.Bytes(mem.Value)) // RFC 8785
		}
		shown, more := cut(v, maxPromptValue)
		fmt.Fprintf(&b, "  %s: %s", termsafe.String(mem.Name), termsafe.String(shown))
		if more > 0 {
			fmt.Fprintf(&b, "…(%d more bytes)", more)
		}
		b.WriteString("\n")
	}
	b.WriteString("Approve only if every argument is what you expect. The approval covers this one call with these exact arguments.")
	return b.String(), b.Len() <= maxPrompt
}

// cut returns at most n bytes of s, ending on a UTF-8 boundary, and how many bytes it left out.
func cut(s string, n int) (string, int) {
	if len(s) <= n {
		return s, 0
	}
	i := n
	for i > 0 && !utf8.RuneStart(s[i]) {
		i--
	}
	return s[:i], len(s) - i
}

// promptReply answers the call with Bulwark's own input request (AC-4;
// 2026-07-28 InputRequiredResult, ElicitRequestFormParams).
func promptReply(m *jsonrpc.Message, message, token string) (*jsonrpc.Message, error) {
	str := func(s string) *jsonrpc.Value { return &jsonrpc.Value{Kind: jsonrpc.String, Str: s} }
	obj := func(kv ...any) *jsonrpc.Value {
		v := &jsonrpc.Value{Kind: jsonrpc.Object}
		for i := 0; i < len(kv); i += 2 {
			v.Members = append(v.Members, jsonrpc.Member{Name: kv[i].(string), Value: kv[i+1].(*jsonrpc.Value)})
		}
		return v
	}
	schema := obj("type", str("object"),
		"properties", obj("approve", obj("type", str("boolean"), "title", str("Approve this call"))),
		"required", &jsonrpc.Value{Kind: jsonrpc.Array, Elems: []*jsonrpc.Value{str("approve")}})
	result := obj("resultType", str("input_required"),
		"inputRequests", obj("bulwark.approve", obj("method", str("elicitation/create"),
			"params", obj("mode", str("form"), "message", str(message), "requestedSchema", schema))),
		"requestState", str(token))
	return jsonrpc.Parse(jsonrpc.Serialize(obj("jsonrpc", str("2.0"), "id", m.ID, "result", result)), 64)
}

// promptRecord is the detail of a broker_prompt record (AC-6). It never holds the token.
func promptRecord(tool string, policies []string, argsMAC string, exp time.Time) map[string]any {
	return map[string]any{"tool": tool, "policies": policies, "args_mac": argsMAC, "expires": exp.UTC().Format(time.RFC3339)}
}

// arguments returns a call's arguments, or null when it has none, so Mint and
// Check digest the same value.
func arguments(params *jsonrpc.Value) *jsonrpc.Value {
	if a := params.Get("arguments"); a != nil {
		return a
	}
	return &jsonrpc.Value{Kind: jsonrpc.Null}
}

// BrokerRetry handles a retry that carries Bulwark's own requestState
// (spec 011 AC-8, AC-9, AC-12). It runs first on the request path, so the
// MRTR check of spec 006 never sees Bulwark's round trip.
type BrokerRetry struct {
	Broker   *broker.Broker
	ServerID string
}

func (*BrokerRetry) Name() string { return "broker_retry" }

func (x *BrokerRetry) Match(m *jsonrpc.Message, d Direction, _ *Session) bool {
	if x.Broker == nil || d != ClientToServer || m.Kind != jsonrpc.Request || m.Method != "tools/call" {
		return false
	}
	st := m.Root.Get("params").Get("requestState")
	return st != nil && st.Kind == jsonrpc.String && strings.HasPrefix(st.Str, broker.Prefix)
}

func (x *BrokerRetry) Handle(_ context.Context, m *jsonrpc.Message, _ Direction, s *Session) (Verdict, *jsonrpc.Message, []Finding, []string, error) {
	params := m.Root.Get("params")
	var a broker.Answer
	ans := params.Get("inputResponses").Get("bulwark.approve")
	if v := ans.Get("action"); v != nil && v.Kind == jsonrpc.String {
		a.Action = v.Str
	}
	if v := ans.Get("content").Get("approve"); v != nil && v.Kind == jsonrpc.Bool {
		a.Approve = v.Bool
	}
	cover, control := x.Broker.Check(params.Get("requestState").Str, x.ServerID, target("tools/call", params), arguments(params), a)
	if control != "" && s.Mode == "enforce" {
		reply, err := blockReply(m, control, s.Revision)
		return Block, reply, nil, []string{control}, err
	}
	var controls []string
	if control != "" { // warn, learn: recorded, and the original call forwarded
		controls = []string{control}
	} else {
		s.Approval, s.Cover = cover.Policies, cover
	}
	return Modify, stripRetry(m), nil, controls, nil
}

// stripRetry is the original call: the retry without inputResponses and requestState (AC-12).
func stripRetry(m *jsonrpc.Message) *jsonrpc.Message {
	root := &jsonrpc.Value{Kind: jsonrpc.Object}
	for _, mem := range m.Root.Members {
		if mem.Name == "params" {
			p := &jsonrpc.Value{Kind: jsonrpc.Object}
			for _, pm := range mem.Value.Members {
				if pm.Name != "inputResponses" && pm.Name != "requestState" {
					p.Members = append(p.Members, pm)
				}
			}
			mem = jsonrpc.Member{Name: "params", Value: p}
		}
		root.Members = append(root.Members, mem)
	}
	return &jsonrpc.Message{Kind: m.Kind, ID: m.ID, Method: m.Method, Root: root}
}

// BrokerPrompt answers a call whose ask the broker puts to the user (AC-4 to
// AC-6). It runs after Taint, so a call taint blocks is never prompted (AC-3).
// It also hands the broker the cover of each approved call it forwards, and
// each such call's response, so an upstream input request is covered once (AC-13).
type BrokerPrompt struct {
	Broker   *broker.Broker
	ServerID string
	MAC      func([]byte) string                                     // the audit log's argument MAC
	Event    func(event string, id *jsonrpc.Value, d map[string]any) // writes a record to this server's stream
}

func (*BrokerPrompt) Name() string { return "broker_prompt" }

func (x *BrokerPrompt) Match(m *jsonrpc.Message, d Direction, s *Session) bool {
	if x.Broker == nil {
		return false
	}
	if d == ServerToClient {
		return m.Kind == jsonrpc.Response && s.Method == "tools/call"
	}
	return m.Kind == jsonrpc.Request && m.Method == "tools/call" && (s.Ask != nil || s.Cover != nil)
}

func (x *BrokerPrompt) Handle(_ context.Context, m *jsonrpc.Message, d Direction, s *Session) (Verdict, *jsonrpc.Message, []Finding, []string, error) {
	id := string(jsonrpc.Serialize(m.ID))
	if d == ServerToClient {
		res := m.Root.Get("result")
		rt, st := res.Get("resultType"), res.Get("requestState")
		state := ""
		if st != nil && st.Kind == jsonrpc.String {
			state = st.Str
		}
		x.Broker.Answered(x.ServerID, id, rt != nil && rt.Kind == jsonrpc.String && rt.Str == "input_required", state)
		return Forward, m, nil, nil, nil
	}
	if s.Ask == nil { // an approved call, forwarded
		x.Broker.Forwarded(x.ServerID, id, s.Cover)
		return Forward, m, nil, nil, nil
	}
	params := m.Root.Get("params")
	name, args := target("tools/call", params), arguments(params)
	message, ok := promptMessage(x.ServerID, name, s.Ask, args)
	if !ok {
		reply, err := blockReply(m, "broker:approval_too_large", s.Revision)
		return Block, reply, nil, []string{"broker:approval_too_large"}, err
	}
	token, exp := x.Broker.Mint(x.ServerID, name, args, s.Ask)
	if x.Event != nil {
		x.Event("broker_prompt", m.ID, promptRecord(name, s.Ask, x.MAC(canon.Bytes(args)), exp))
	}
	reply, err := promptReply(m, message, token)
	return Block, reply, nil, nil, err
}
