package pipeline

import (
	"fmt"
	"slices"
	"strings"
	"time"
	"unicode/utf8"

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
