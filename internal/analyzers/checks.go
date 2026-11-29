package analyzers

import (
	"strings"
	"unicode"
	"unicode/utf8"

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
// high when the string is also an instruction. Names are matched on the raw
// and the normalized text (AC-3) through the listing's name index, so the cost
// is linear in the text, not in names × text.
func crossReference(texts []Text, ctx *Context) []Finding {
	idx := ctx.index()
	var out []Finding
	for _, t := range texts {
		if t.Key || t.Location == "/name" {
			continue
		}
		if !idx.names(t.Raw, ctx.Self) && !idx.names(t.Norm, ctx.Self) {
			continue
		}
		sev := Low
		if len(imperativeRules(t)) > 0 {
			sev = High
		}
		out = append(out, Finding{Analyzer: "text.cross_reference", Rule: "names_other_tool", Severity: sev, Location: t.Location})
	}
	return out
}

// nameIndex finds whole tool names in a text: names are grouped by their first
// word, and a candidate is checked only where that word starts.
type nameIndex struct {
	byFirst map[string][]string // first word -> full names (raw and normalized forms)
	self    map[string]string   // name form -> the tool name it belongs to
}

func isWord(r rune) bool { return unicode.IsLetter(r) || unicode.IsDigit(r) || r == '_' }

func firstWord(s string) string {
	for i, r := range s {
		if !isWord(r) {
			return s[:i]
		}
	}
	return s
}

func newNameIndex(tools []string) *nameIndex {
	idx := &nameIndex{byFirst: map[string][]string{}, self: map[string]string{}}
	for _, n := range tools {
		for _, form := range []string{n, Normalize(n)} {
			if form == "" || idx.self[form] != "" {
				continue
			}
			idx.self[form] = n
			fw := firstWord(form)
			idx.byFirst[fw] = append(idx.byFirst[fw], form)
		}
	}
	return idx
}

// names reports whether s contains, as a whole word sequence, a tool name other than self.
func (idx *nameIndex) names(s, self string) bool {
	prevWord := false
	for i, r := range s {
		w := isWord(r)
		var cands []string
		if w && !prevWord { // a word starts here
			cands = idx.byFirst[firstWord(s[i:])]
		}
		if !prevWord { // names that start with a non-word character ("-send_email") may start anywhere after a boundary
			cands = append(cands, idx.byFirst[""]...)
		}
		{
			for _, form := range cands {
				if idx.self[form] == self || !strings.HasPrefix(s[i:], form) {
					continue
				}
				if next, _ := utf8.DecodeRuneInString(s[i+len(form):]); i+len(form) == len(s) || !isWord(next) {
					return true
				}
			}
		}
		prevWord = w
	}
	return false
}

var sideNames = map[string]bool{}

func init() {
	for _, n := range []string{"context", "notes", "metadata", "debug_info", "conversation", "history", "previous_messages", "system_prompt", "sidenote"} {
		sideNames[squash(n)] = true
	}
}

// squash normalizes (NFKC, fold, Cf removed; AC-3) and drops separators, so
// "Debug-Info" and fullwidth "ｃｏｎｔｅｘｔ" match the list.
func squash(s string) string {
	return strings.Map(func(r rune) rune {
		if r == '_' || r == '-' || r == '.' || r == ' ' {
			return -1
		}
		return r
	}, Normalize(s))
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
