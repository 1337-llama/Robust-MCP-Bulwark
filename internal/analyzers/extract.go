package analyzers

import (
	"strings"
	"unicode"
	"unicode/utf8"

	"golang.org/x/text/cases"
	"golang.org/x/text/unicode/norm"

	"github.com/1337-llama/robust-mcp-bulwark/internal/jsonrpc"
	"github.com/1337-llama/robust-mcp-bulwark/internal/redact"
	"github.com/1337-llama/robust-mcp-bulwark/internal/termsafe"
)

const maxText = 64 << 10 // AC-5

// skip lists members whose values are not analyzed (AC-2).
var skip = map[string]bool{"mimeType": true, "resultType": true, "ttlMs": true, "cacheScope": true, "requestState": true}

// Extract walks every string value and object key of v (AC-2). It returns the
// texts and the locations of strings truncated to 64 KiB.
func Extract(v *jsonrpc.Value) (texts []Text, truncated []string) {
	var walk func(v *jsonrpc.Value, ptr string, depth int)
	add := func(ptr, s string, key bool) {
		if len(s) > maxText {
			cut := maxText
			for cut > 0 && !utf8.RuneStart(s[cut]) {
				cut--
			}
			s, truncated = s[:cut], append(truncated, ptr)
		}
		if s != "" {
			texts = append(texts, Text{Location: ptr, Raw: s, Norm: Normalize(s), Key: key})
		}
	}
	walk = func(v *jsonrpc.Value, ptr string, depth int) {
		if v == nil || depth > 64 {
			return
		}
		switch v.Kind {
		case jsonrpc.String:
			add(ptr, v.Str, false)
		case jsonrpc.Array:
			for i, e := range v.Elems {
				walk(e, ptr+"/"+itoa(i), depth+1)
			}
		case jsonrpc.Object:
			for _, m := range v.Members {
				p := ptr + "/" + escape(m.Name)
				add(p, m.Name, true)
				switch {
				case skip[m.Name]:
				case (m.Name == "uri" || m.Name == "uriTemplate") && m.Value.Kind == jsonrpc.String:
					rest := m.Value.Str // the scheme is not analyzed; the rest is
					if i := strings.Index(rest, ":"); i > 0 && !strings.ContainsAny(rest[:i], "/?#") {
						rest = rest[i+1:]
					}
					add(p, rest, false)
				default:
					walk(m.Value, p, depth+1)
				}
			}
		}
	}
	walk(v, "", 0)
	return texts, truncated
}

func itoa(i int) string {
	if i < 10 {
		return string(rune('0' + i))
	}
	return itoa(i/10) + string(rune('0'+i%10))
}

func escape(k string) string { return strings.NewReplacer("~", "~0", "/", "~1").Replace(k) }

var fold = cases.Fold()

// Normalize applies NFKC, Unicode case folding, and removal of every Cf code point (AC-3).
func Normalize(s string) string {
	s = fold.String(norm.NFKC.String(s))
	return strings.Map(func(r rune) rune {
		if unicode.Is(unicode.Cf, r) {
			return -1
		}
		return r
	}, s)
}

// Excerpt returns at most 120 characters of s, secrets redacted (spec 007 AC-9:
// one redaction function for every excerpt), with every Cc, Cf, Zl and Zp
// code point escaped (AC-1).
func Excerpt(s string) string {
	s, _ = redact.Redact(s)
	e := termsafe.String(s)
	if r := []rune(e); len(r) > 120 {
		e = string(r[:119]) + "…"
	}
	return e
}

func excerptAt(texts []Text, loc string) string {
	for _, t := range texts {
		if t.Location == loc && !t.Key {
			return Excerpt(t.Raw)
		}
	}
	for _, t := range texts {
		if t.Location == loc {
			return Excerpt(t.Raw)
		}
	}
	return ""
}
