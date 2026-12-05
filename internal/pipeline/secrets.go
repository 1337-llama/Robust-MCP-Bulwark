package pipeline

import (
	"context"
	"fmt"
	"sort"
	"strings"

	"github.com/1337-llama/robust-mcp-bulwark/internal/analyzers"
	"github.com/1337-llama/robust-mcp-bulwark/internal/jsonrpc"
	"github.com/1337-llama/robust-mcp-bulwark/internal/redact"
)

// Secrets scans requests and results for well-known secret formats (spec 007).
// Requests: tools/call arguments and MRTR inputResponses (AC-3, AC-4).
// Results: tools/call and resources/read results and errors (AC-3, AC-5).
type Secrets struct {
	Requests string // deny | redact | audit
	Results  string // redact | audit
	Token    string // the server's bearer token, one more secret rule (spec 012 AC-14)
}

// redact applies the rules, then the server's token as rule upstream_token.
func (x *Secrets) redact(s string) (string, []redact.Match) {
	red, ms := redact.Redact(s)
	if x.Token == "" || !strings.Contains(red, x.Token) {
		return red, ms
	}
	for range strings.Count(red, x.Token) {
		ms = append(ms, redact.Match{Rule: "upstream_token", Severity: "high"})
	}
	return strings.ReplaceAll(red, x.Token, "[REDACTED:upstream_token]"), ms
}

func (*Secrets) Name() string { return "secrets" }

func (x *Secrets) Match(m *jsonrpc.Message, d Direction, s *Session) bool {
	if d == ClientToServer {
		return m.Kind == jsonrpc.Request && mrtrMethods[m.Method]
	}
	return m.Kind == jsonrpc.Response && (s.Method == "tools/call" || s.Method == "resources/read")
}

// isBinary: base64 blobs are not scanned (AR-9): an image or audio content
// item's data, and a resource's blob (an object with a uri). error.data and
// any other data or blob member are scanned.
func isBinary(obj *jsonrpc.Value, member string) bool {
	if member == "blob" {
		u := obj.Get("uri")
		return u != nil && u.Kind == jsonrpc.String
	}
	t := obj.Get("type")
	return member == "data" && t != nil && t.Kind == jsonrpc.String && (t.Str == "image" || t.Str == "audio")
}

// scan walks every decoded string and key under v. With mask, it returns a
// copy with each match replaced; a masked key gets a per-object counter so no
// duplicate key appears (AC-7).
// skipBinary is true only for results: in a request the agent controls every
// field, so nothing is skipped.
func (x *Secrets) scan(v *jsonrpc.Value, ptr string, mask, skipBinary bool, out *[]Finding) (*jsonrpc.Value, bool) {
	if v == nil {
		return v, false
	}
	red := func(s string) string { r, _ := x.redact(s); return r }
	note := func(loc, s string, ms []redact.Match) {
		for _, m := range ms {
			*out = append(*out, Finding{Analyzer: "secrets", Rule: m.Rule, Severity: m.Severity, Location: loc, Excerpt: analyzers.Excerpt(red(s))})
		}
	}
	switch v.Kind {
	case jsonrpc.String:
		masked, ms := x.redact(v.Str)
		if len(ms) == 0 {
			return v, false
		}
		note(ptr, v.Str, ms)
		if !mask {
			if !skipBinary || x.Token == "" || !strings.Contains(v.Str, x.Token) {
				return v, false
			}
			// In a result, the gateway's own token never reaches the client, even under audit (spec 012 AC-14).
			return &jsonrpc.Value{Kind: jsonrpc.String, Str: strings.ReplaceAll(v.Str, x.Token, "[REDACTED:upstream_token]")}, true
		}
		return &jsonrpc.Value{Kind: jsonrpc.String, Str: masked}, true
	case jsonrpc.Array:
		var elems []*jsonrpc.Value
		changed := false
		for i, e := range v.Elems {
			ne, c := x.scan(e, fmt.Sprintf("%s/%d", ptr, i), mask, skipBinary, out)
			elems, changed = append(elems, ne), changed || c
		}
		if !changed {
			return v, false
		}
		return &jsonrpc.Value{Kind: jsonrpc.Array, Elems: elems}, true
	case jsonrpc.Object:
		var members []jsonrpc.Member
		changed, n := false, 0
		taken := map[string]bool{}
		for _, mem := range v.Members {
			taken[mem.Name] = true
		}
		for _, mem := range v.Members {
			name := mem.Name
			redKey, ms := x.redact(mem.Name)
			p := ptr + "/" + escapePtr(redKey) // a location never carries the secret (AC-8)
			if len(ms) > 0 {
				note(p, mem.Name, ms)
				if !mask && skipBinary && x.Token != "" && strings.Contains(name, x.Token) { // as for a string value
					name, changed = strings.ReplaceAll(name, x.Token, "[REDACTED:upstream_token]"), true
				}
				if mask {
					for { // a counter no other member of this object uses (AC-7)
						n++
						if name = fmt.Sprintf("[REDACTED:%s:%d]", ms[0].Rule, n); !taken[name] {
							break
						}
					}
					taken[name], changed = true, true
				}
			}
			val := mem.Value
			if !skipBinary || !isBinary(v, mem.Name) {
				var c bool
				val, c = x.scan(mem.Value, p, mask, skipBinary, out)
				changed = changed || c
			}
			members = append(members, jsonrpc.Member{Name: name, Value: val})
		}
		if !changed {
			return v, false
		}
		return &jsonrpc.Value{Kind: jsonrpc.Object, Members: members}, true
	}
	return v, false
}

func secretControls(fs []Finding) []string {
	seen := map[string]bool{}
	var out []string
	for _, f := range fs {
		if c := "secrets:" + f.Rule; !seen[c] {
			seen[c] = true
			out = append(out, c)
		}
	}
	sort.Strings(out)
	return out
}

func (x *Secrets) Handle(_ context.Context, m *jsonrpc.Message, d Direction, s *Session) (Verdict, *jsonrpc.Message, []Finding, []string, error) {
	var fs []Finding
	if d == ServerToClient {
		mask := x.Results != "audit" // redact by default, in every mode (AC-5, AC-6)
		out := m
		for _, part := range []string{"result", "error"} {
			if v := m.Root.Get(part); v != nil {
				nv, changed := x.scan(v, "/"+part, mask, true, &fs)
				if changed {
					out = replace(out, []string{part}, nv)
				}
			}
		}
		if len(fs) == 0 {
			return Forward, m, nil, nil, nil
		}
		if !mask {
			if out != m { // only the upstream token was replaced (spec 012 AC-14)
				return Modify, out, fs, []string{"secrets:upstream_token"}, nil
			}
			return Forward, m, fs, nil, nil // audit: findings, no control (AC-19a)
		}
		return Modify, out, fs, secretControls(fs), nil
	}
	params := m.Root.Get("params")
	mask := s.Mode == "enforce" && x.Requests == "redact"
	out := m
	for _, part := range []string{"arguments", "inputResponses"} {
		if part == "arguments" && m.Method != "tools/call" {
			continue
		}
		if v := params.Get(part); v != nil {
			nv, changed := x.scan(v, "/params/"+part, mask, false, &fs)
			if changed {
				out = replace(out, []string{"params", part}, nv)
			}
		}
	}
	if len(fs) == 0 || x.Requests == "audit" {
		return Forward, m, fs, nil, nil
	}
	controls := secretControls(fs)
	switch {
	case s.Mode != "enforce": // warn, learn: recorded and forwarded unchanged (AC-6)
		return Forward, m, fs, controls, nil
	case x.Requests == "redact":
		return Modify, out, fs, controls, nil
	}
	reply, err := blockReply(m, controls[0], s.Revision) // deny: checked before, and independent of, the policy (AC-4)
	return Block, reply, fs, controls, err
}
