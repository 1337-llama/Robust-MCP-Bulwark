// Package httpup is the Streamable HTTP upstream (MCP 2026-07-28; spec 012).
//
// headers.go derives the request metadata headers from the serialized body
// that is sent (spec 012 AC-3 to AC-5), and checks x-mcp-header annotations
// (AC-6), per the 2026-07-28 Streamable HTTP page, "Request Metadata".
package httpup

import (
	"encoding/base64"
	"fmt"
	"regexp"
	"strconv"
	"strings"

	"github.com/1337-llama/robust-mcp-bulwark/internal/jsonrpc"
)

const (
	sentinelPrefix = "=?base64?"
	sentinelSuffix = "?="
	maxSafeInt     = 1<<53 - 1 // the page's JavaScript safe range
)

// Param is one x-mcp-header annotation of a tool's inputSchema.
type Param struct {
	Header string   // the name in Mcp-Param-<Header>
	Path   []string // the chain of properties keys to the annotated property
	Type   string   // string, integer or boolean
}

// ValueError is an argument that doesn't fit its annotation (AC-4): the call
// is refused with -32602 and not sent.
type ValueError struct {
	Param  Param
	Reason string
}

func (e *ValueError) Error() string {
	return fmt.Sprintf("argument %s for header Mcp-Param-%s: %s", strings.Join(e.Param.Path, "."), e.Param.Header, e.Reason)
}

// Encode returns a header value, in the Base64 sentinel form when the value
// has a byte outside 0x20-0x7E (a tab included), leading or trailing
// whitespace, or itself looks like the sentinel (AC-5).
func Encode(v string) string {
	plain := v == strings.TrimSpace(v) && !(strings.HasPrefix(v, sentinelPrefix) && strings.HasSuffix(v, sentinelSuffix))
	for i := 0; plain && i < len(v); i++ {
		plain = v[i] >= 0x20 && v[i] <= 0x7e
	}
	if plain {
		return v
	}
	return sentinelPrefix + base64.StdEncoding.EncodeToString([]byte(v)) + sentinelSuffix
}

// Decode undoes Encode; a value that isn't a valid sentinel is returned as is.
func Decode(v string) string {
	if inner, ok := strings.CutPrefix(v, sentinelPrefix); ok {
		if inner, ok = strings.CutSuffix(inner, sentinelSuffix); ok {
			if b, err := base64.StdEncoding.DecodeString(inner); err == nil {
				return string(b)
			}
		}
	}
	return v
}

var intRe = regexp.MustCompile(`^-?(0|[1-9][0-9]*)$`)

// Headers returns the metadata headers for one serialized request body
// (AC-3, AC-4). tools holds each tool's annotations from the server's latest
// tools/list. Every value comes from body, never from the client's request.
// It is a plain map, so that only httpup.go imports net/http (spec 012 plan).
func Headers(body []byte, tools map[string][]Param) (map[string]string, error) {
	m, err := jsonrpc.Parse(body, 64)
	if err != nil {
		return nil, err
	}
	h := map[string]string{"Mcp-Method": m.Method}
	params := m.Root.Get("params")
	if v := params.Get("_meta").Get("io.modelcontextprotocol/protocolVersion"); v != nil && v.Kind == jsonrpc.String {
		h["MCP-Protocol-Version"] = v.Str
	}
	for _, k := range []string{"Mcp-Method", "MCP-Protocol-Version"} { // sent as is, so they must be visible ASCII
		for i := 0; i < len(h[k]); i++ {
			if h[k][i] < 0x21 || h[k][i] > 0x7e {
				return nil, fmt.Errorf("%s holds a character that can't go in a header", k)
			}
		}
	}
	field := map[string]string{"tools/call": "name", "prompts/get": "name", "resources/read": "uri"}[m.Method]
	if v := params.Get(field); field != "" && v != nil && v.Kind == jsonrpc.String {
		h["Mcp-Name"] = Encode(v.Str)
	}
	if _, named := h["Mcp-Name"]; m.Method != "tools/call" || !named {
		return h, nil
	}
	for _, p := range tools[params.Get("name").Str] {
		v := params.Get("arguments")
		for _, k := range p.Path {
			if v == nil || v.Kind != jsonrpc.Object {
				v = nil
				break
			}
			v = v.Get(k)
		}
		if v == nil || v.Kind == jsonrpc.Null { // absent or null: no header
			continue
		}
		var s string
		switch {
		case p.Type == "string" && v.Kind == jsonrpc.String:
			s = v.Str
		case p.Type == "boolean" && v.Kind == jsonrpc.Bool:
			s = strconv.FormatBool(v.Bool)
		case p.Type == "integer" && v.Kind == jsonrpc.Number:
			n, err := strconv.ParseInt(v.Num, 10, 64)
			if !intRe.MatchString(v.Num) || err != nil || n > maxSafeInt || n < -maxSafeInt {
				return nil, &ValueError{p, "not an integer literal within ±(2^53-1)"}
			}
			s = v.Num
		default:
			return nil, &ValueError{p, "not a " + p.Type}
		}
		h["Mcp-Param-"+p.Header] = Encode(s)
	}
	return h, nil
}

// tchar is RFC 9110 §5.6.2's token character set, for x-mcp-header values.
var tokenRe = regexp.MustCompile("^[!#$%&'*+\\-.^_`|~0-9A-Za-z]+$")

// nameMaps are schema keywords whose members are names mapped to schemas.
var nameMaps = map[string]bool{"properties": true, "patternProperties": true, "$defs": true, "definitions": true, "dependentSchemas": true}

// dataKeys hold instance data, not schemas.
var dataKeys = map[string]bool{"const": true, "default": true, "enum": true, "examples": true}

// ToolParams returns a tool inputSchema's x-mcp-header annotations, or the
// reason the tool is invalid (AC-6): an annotation that is empty, not a token,
// not case-insensitively unique, on a type other than string, integer or
// boolean, or not reachable from the root through properties keys alone.
func ToolParams(schema *jsonrpc.Value) ([]Param, string) {
	var params []Param
	seen := map[string]bool{}
	var reachable func(s *jsonrpc.Value, path []string) string
	reachable = func(s *jsonrpc.Value, path []string) string {
		props := s.Get("properties")
		if props == nil || props.Kind != jsonrpc.Object {
			return ""
		}
		for _, m := range props.Members {
			p := append(append([]string(nil), path...), m.Name)
			if m.Value.Kind != jsonrpc.Object {
				continue
			}
			if a := m.Value.Get("x-mcp-header"); a != nil {
				if a.Kind != jsonrpc.String || !tokenRe.MatchString(a.Str) {
					return fmt.Sprintf("x-mcp-header on %s is not an HTTP token", strings.Join(p, "."))
				}
				if seen[strings.ToLower(a.Str)] {
					return fmt.Sprintf("x-mcp-header %q is not unique", a.Str)
				}
				seen[strings.ToLower(a.Str)] = true
				t := m.Value.Get("type")
				if t == nil || t.Kind != jsonrpc.String || (t.Str != "string" && t.Str != "integer" && t.Str != "boolean") {
					return fmt.Sprintf("x-mcp-header on %s needs type string, integer or boolean", strings.Join(p, "."))
				}
				params = append(params, Param{a.Str, p, t.Str})
			}
			if r := reachable(m.Value, p); r != "" {
				return r
			}
		}
		return ""
	}
	if schema == nil || schema.Kind != jsonrpc.Object {
		return nil, ""
	}
	if r := reachable(schema, nil); r != "" {
		return nil, r
	}
	if n := count(schema); n != len(params) {
		return nil, "an x-mcp-header annotation is not reachable through properties keys alone"
	}
	return params, ""
}

// count returns the number of x-mcp-header annotations anywhere in a schema.
func count(s *jsonrpc.Value) int {
	n := 0
	switch s.Kind {
	case jsonrpc.Object:
		for _, m := range s.Members {
			switch {
			case m.Name == "x-mcp-header":
				n++
			case dataKeys[m.Name]:
			case nameMaps[m.Name] && m.Value.Kind == jsonrpc.Object:
				for _, sub := range m.Value.Members { // names, then schemas
					n += count(sub.Value)
				}
			default:
				n += count(m.Value)
			}
		}
	case jsonrpc.Array:
		for _, e := range s.Elems {
			n += count(e)
		}
	}
	return n
}

// Dropped is a tool removed from a listing, and why (an http.invalid_header_tool record).
type Dropped struct{ Tool, Reason string }

// FilterTools removes from a tools/list result every tool whose annotations
// are invalid (AC-6), in place, and returns the kept tools' annotations.
func FilterTools(result *jsonrpc.Value) (map[string][]Param, []Dropped) {
	tools := result.Get("tools")
	if tools == nil || tools.Kind != jsonrpc.Array {
		return nil, nil
	}
	params := map[string][]Param{}
	var dropped []Dropped
	kept := tools.Elems[:0:0]
	for _, t := range tools.Elems {
		name := t.Get("name")
		ps, reason := ToolParams(t.Get("inputSchema"))
		if reason != "" {
			n := ""
			if name != nil {
				n = name.Str
			}
			dropped = append(dropped, Dropped{n, reason})
			continue
		}
		if name != nil && name.Kind == jsonrpc.String {
			params[name.Str] = append([]Param{}, ps...)
		}
		kept = append(kept, t)
	}
	tools.Elems = kept
	return params, dropped
}
