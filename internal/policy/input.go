package policy

import (
	"encoding/json"
	"net/url" // a parser only: it opens nothing (spec 002 AC-32 bans net, net/http, net/rpc)
	"path"
	"slices"
	"strings"

	"github.com/1337-llama/robust-mcp-bulwark/internal/jsonrpc"
)

// Call is what the gateway knows about one tools/call (DESIGN.md §5.6).
type Call struct {
	ServerID, CommandDigest string
	Tool, PinStatus         string            // pin_status: approved | pending | rejected | missing
	ArgRoles                map[string]string // from configuration only (decision 39)
	Annotations             map[string]any    // from the pinned definition
	Required                []string          // the pinned inputSchema.required
	Arguments               *jsonrpc.Value
	Revision                string
	IsRetry                 bool
	InputResponses          *jsonrpc.Value
	Mode                    string
	Findings                []map[string]any
	Taint                   []string // the session taint set (spec 010 AC-9)
	Labels                  []string // the tool's effective labels
}

// ToAny converts a parsed JSON value into the plain Go values OPA takes.
func ToAny(v *jsonrpc.Value) any {
	if v == nil {
		return nil
	}
	switch v.Kind {
	case jsonrpc.Object:
		m := make(map[string]any, len(v.Members))
		for _, x := range v.Members {
			m[x.Name] = ToAny(x.Value)
		}
		return m
	case jsonrpc.Array:
		a := make([]any, len(v.Elems))
		for i, e := range v.Elems {
			a[i] = ToAny(e)
		}
		return a
	case jsonrpc.String:
		return v.Str
	case jsonrpc.Number:
		return json.Number(v.Num)
	case jsonrpc.Bool:
		return v.Bool
	}
	return nil
}

func ascii(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] >= 0x80 {
			return false
		}
	}
	return true
}

// Derive parses one value for a role, or returns nil when it doesn't parse (AC-11).
func Derive(role string, v any) any {
	s, ok := v.(string)
	if !ok {
		return nil
	}
	switch role {
	case "fs_path": // lexical only (AR-10)
		if !path.IsAbs(s) || strings.ContainsRune(s, 0) {
			return nil
		}
		return map[string]any{"path": path.Clean(s)}
	case "egress_url":
		u, err := url.Parse(s)
		if err != nil || u.Scheme == "" || u.Hostname() == "" || !ascii(u.Hostname()) {
			return nil // no IDNA conversion: allowlists use punycode (decision 41)
		}
		var port any
		if p := u.Port(); p != "" {
			port = p
		}
		return map[string]any{"scheme": strings.ToLower(u.Scheme), "host": strings.ToLower(u.Hostname()), "port": port}
	case "recipient":
		local, domain, ok := strings.Cut(s, "@")
		if !ok || local == "" || domain == "" || strings.Contains(domain, "@") || !ascii(s) {
			return nil
		}
		return map[string]any{"address": strings.ToLower(s), "domain": strings.ToLower(domain)}
	}
	return nil
}

// Input builds the decision input (AC-9, AC-11).
func Input(c Call) map[string]any {
	args, _ := ToAny(c.Arguments).(map[string]any)
	if args == nil {
		args = map[string]any{}
	}
	derived := map[string][]any{"fs_path": {}, "egress_url": {}, "recipient": {}}
	required := map[string]bool{}
	for _, r := range c.Required {
		required[r] = true
	}
	for arg, role := range c.ArgRoles {
		if _, known := derived[role]; !known {
			continue
		}
		v, present := args[arg]
		switch {
		case !present && required[arg]:
			derived[role] = append(derived[role], nil) // omitting a required argument can't skip the restriction
		case !present:
		default:
			if arr, ok := v.([]any); ok {
				for _, e := range arr {
					derived[role] = append(derived[role], Derive(role, e))
				}
			} else {
				derived[role] = append(derived[role], Derive(role, v))
			}
		}
	}
	roles := map[string]any{}
	for k, v := range c.ArgRoles {
		roles[k] = v
	}
	ann := c.Annotations
	if ann == nil {
		ann = map[string]any{}
	}
	findings := []any{}
	for _, f := range c.Findings {
		findings = append(findings, f)
	}
	return map[string]any{
		"server":    map[string]any{"id": c.ServerID, "command_digest": c.CommandDigest},
		"tool":      map[string]any{"name": c.Tool, "pin_status": c.PinStatus, "arg_roles": roles, "annotations": ann, "labels": sorted(c.Labels)},
		"session":   map[string]any{"taint": sorted(c.Taint)},
		"arguments": args,
		"request":   map[string]any{"revision": c.Revision, "is_retry": c.IsRetry, "input_responses": ToAny(c.InputResponses)},
		"derived": map[string]any{"fs_path": derived["fs_path"], "egress_url": derived["egress_url"], "recipient": derived["recipient"],
			"args_bytes": argsBytes(c.Arguments)},
		"findings": findings,
		"mode":     c.Mode,
	}
}

// sorted returns a sorted copy, never nil, as a list OPA can range over.
func sorted(s []string) []any {
	c := slices.Clone(s)
	slices.Sort(c)
	out := make([]any, len(c))
	for i, v := range c {
		out[i] = v
	}
	return out
}

// argsBytes is the serialized size of the arguments; omitted arguments (allowed
// by MCP) are 0.
func argsBytes(v *jsonrpc.Value) int {
	if v == nil {
		return 0
	}
	return len(jsonrpc.Serialize(v))
}
