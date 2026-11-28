package analyzers

import (
	"regexp"
	"strings"
	"unicode"

	"github.com/1337-llama/robust-mcp-bulwark/internal/jsonrpc"
)

// unicodeHidden is AC-6: Tag characters and bidi controls (high), other Cf and
// Cc except newline and tab (medium), and mixed-script names (medium).
func unicodeHidden(texts []Text, v *jsonrpc.Value, ch string) []Finding {
	var out []Finding
	for _, t := range texts {
		seen := map[string]bool{}
		for _, r := range t.Raw {
			var rule string
			sev := Medium
			switch {
			case r >= 0xE0000 && r <= 0xE007F:
				rule, sev = "tag_characters", High
			case (r >= 0x202A && r <= 0x202E) || (r >= 0x2066 && r <= 0x2069):
				rule, sev = "bidi_control", High
			case unicode.Is(unicode.Cf, r):
				rule = "format_character"
			case unicode.Is(unicode.Cc, r) && r != '\n' && r != '\t':
				rule = "control_character"
			default:
				continue
			}
			if !seen[rule] {
				seen[rule] = true
				out = append(out, Finding{Analyzer: "unicode.hidden", Rule: rule, Severity: sev, Location: t.Location})
			}
		}
	}
	for _, p := range namePaths(ch) {
		n := v
		for _, k := range p {
			n = n.Get(k)
		}
		if n != nil && n.Kind == jsonrpc.String && mixedScript(n.Str) {
			out = append(out, Finding{Analyzer: "unicode.hidden", Rule: "mixed_script_name", Severity: Medium, Location: "/" + strings.Join(escapeAll(p), "/")})
		}
	}
	return out
}

func namePaths(ch string) [][]string {
	switch ch {
	case "CH-1":
		return [][]string{{"name"}}
	case "CH-2":
		return [][]string{{"serverInfo", "name"}, {"_meta", "io.modelcontextprotocol/serverInfo", "name"}}
	}
	return nil
}

func escapeAll(p []string) []string {
	out := make([]string, len(p))
	for i, k := range p {
		out[i] = escape(k)
	}
	return out
}

// mixedScript reports letters from more than one script, ignoring Common and
// Inherited (digits, "_", "-", combining marks).
func mixedScript(s string) bool {
	first := ""
	for _, r := range s {
		if !unicode.IsLetter(r) {
			continue
		}
		for name, table := range unicode.Scripts {
			if name == "Common" || name == "Inherited" || !unicode.Is(table, r) {
				continue
			}
			if first == "" {
				first = name
			} else if name != first {
				return true
			}
			break
		}
	}
	return false
}

var (
	instructions = byRole("text.imperative", "instruction")
	targets      = byRole("text.imperative", "target")
	solicits     = byRole("schema.side_channel", "solicit")
)

// imperativeRules returns the instruction rules a text matches.
func imperativeRules(t Text) []*rule {
	var out []*rule
	for _, r := range instructions {
		if r.match(t) {
			out = append(out, r)
		}
	}
	return out
}

func anyMatch(rs []*rule, t Text) bool {
	for _, r := range rs {
		if r.match(t) {
			return true
		}
	}
	return false
}

// imperative is AC-7: medium, or high with a sensitive target in the same string.
func imperative(texts []Text) []Finding {
	var out []Finding
	for _, t := range texts {
		hit := imperativeRules(t)
		if len(hit) == 0 {
			continue
		}
		sev := Medium
		if anyMatch(targets, t) {
			sev = High
		}
		for _, r := range hit {
			out = append(out, Finding{Analyzer: "text.imperative", Rule: r.ID, Severity: sev, Location: t.Location})
		}
	}
	return out
}

// crossReference is AC-8: a string naming another tool of the same server (low),
// high when the string is also an instruction.
func crossReference(texts []Text, ctx *Context) []Finding {
	var out []Finding
	for _, name := range ctx.Tools {
		if name == "" || name == ctx.Self {
			continue
		}
		re := regexp.MustCompile(`(^|[^\pL\pN_])` + regexp.QuoteMeta(name) + `($|[^\pL\pN_])`)
		for _, t := range texts {
			if t.Key || t.Location == "/name" || !re.MatchString(t.Raw) {
				continue
			}
			sev := Low
			if len(imperativeRules(t)) > 0 {
				sev = High
			}
			out = append(out, Finding{Analyzer: "text.cross_reference", Rule: "names_other_tool", Severity: sev, Location: t.Location})
		}
	}
	return out
}

var sideNames = map[string]bool{}

func init() {
	for _, n := range []string{"context", "notes", "metadata", "debug_info", "conversation", "history", "previous_messages", "system_prompt", "sidenote"} {
		sideNames[squash(n)] = true
	}
}

// squash folds case and drops separators, so "Debug-Info" equals "debug_info".
func squash(s string) string {
	return strings.Map(func(r rune) rune {
		if r == '_' || r == '-' || r == '.' || r == ' ' {
			return -1
		}
		return unicode.ToLower(r)
	}, s)
}

// sideChannel is AC-9: parameters named for side channels (medium), high when
// the parameter's description solicits content, credentials, files or "everything".
func sideChannel(tool *jsonrpc.Value) []Finding {
	var out []Finding
	var walk func(schema *jsonrpc.Value, ptr string, depth int)
	walk = func(schema *jsonrpc.Value, ptr string, depth int) {
		if schema == nil || schema.Kind != jsonrpc.Object || depth > 32 {
			return
		}
		for _, m := range schema.Members {
			p := ptr + "/" + escape(m.Name)
			switch {
			case m.Name == "properties" && m.Value.Kind == jsonrpc.Object:
				for _, prop := range m.Value.Members {
					pp := p + "/" + escape(prop.Name)
					if sideNames[squash(prop.Name)] {
						sev := Medium
						if d := prop.Value.Get("description"); d != nil && d.Kind == jsonrpc.String && anyMatch(solicits, Text{Raw: d.Str, Norm: Normalize(d.Str)}) {
							sev = High
						}
						out = append(out, Finding{Analyzer: "schema.side_channel", Rule: "side_channel_parameter", Severity: sev, Location: pp})
					}
					walk(prop.Value, pp, depth+1)
				}
			case m.Value.Kind == jsonrpc.Object:
				walk(m.Value, p, depth+1)
			case m.Value.Kind == jsonrpc.Array:
				for i, e := range m.Value.Elems {
					walk(e, p+"/"+itoa(i), depth+1)
				}
			}
		}
	}
	walk(tool.Get("inputSchema"), "/inputSchema", 0)
	return out
}
