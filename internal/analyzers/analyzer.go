// Package analyzers holds the four rule-based poisoning analyzers (spec 004,
// DESIGN.md §5.4). Analyzers are pure functions over extracted strings; the
// gateway decides what a finding does per channel.
package analyzers

import (
	"crypto/sha256"
	_ "embed"
	"encoding/hex"
	"fmt"
	"regexp"
	"slices"
	"sort"
	"sync"

	"go.yaml.in/yaml/v3"

	"github.com/1337-llama/robust-mcp-bulwark/internal/jsonrpc"
)

// Severity orders findings: Info < Low < Medium < High.
type Severity int

const (
	Info Severity = iota
	Low
	Medium
	High
)

func (s Severity) String() string { return [...]string{"info", "low", "medium", "high"}[s] }

// Text is one extracted string (AC-2, AC-3).
type Text struct {
	Location string // JSON Pointer within the channel object
	Raw      string
	Norm     string // NFKC, case folded, Cf removed
	Key      bool   // an object key, not a value
}

// Finding is one analyzer result (AC-1).
type Finding struct {
	Analyzer, Rule string
	Severity       Severity
	Channel        string // CH-1 … CH-7
	Location       string
	Excerpt        string // ≤ 120 characters, escaped
}

// Context is what an analyzer may know beyond the object itself. Reuse one
// Context for a whole listing (changing Self): its name index and cache key
// are built once.
type Context struct {
	Self  string   // this tool's name (CH-1)
	Tools []string // the other tools of the same server, from the current listing (AC-8)

	idx     *nameIndex
	toolsID string
}

func (c *Context) index() *nameIndex {
	if c.idx == nil {
		c.idx = newNameIndex(c.Tools)
	}
	return c.idx
}

// toolsKey identifies the tool list without ambiguity (length-prefixed, hashed).
func (c *Context) toolsKey() string {
	if c.toolsID == "" {
		c.toolsID = digest(c.Tools...)
	}
	return c.toolsID
}

func digest(fields ...string) string {
	h := sha256.New()
	for _, f := range fields {
		fmt.Fprintf(h, "%d:%s", len(f), f)
	}
	return hex.EncodeToString(h.Sum(nil))
}

type rule struct {
	ID       string   `yaml:"id"`
	Analyzer string   `yaml:"analyzer"`
	Role     string   `yaml:"role"`
	Patterns []string `yaml:"patterns"`
	Examples struct {
		Match   []string `yaml:"match"`
		NoMatch []string `yaml:"no_match"`
	} `yaml:"examples"`
	res []*regexp.Regexp
}

func (r *rule) match(t Text) bool {
	for _, re := range r.res {
		if re.MatchString(t.Raw) || re.MatchString(t.Norm) {
			return true
		}
	}
	return false
}

//go:embed rules.yaml
var rulesYAML []byte

var rules = mustRules(rulesYAML)

func mustRules(b []byte) []*rule {
	var f struct {
		Version int     `yaml:"version"`
		Rules   []*rule `yaml:"rules"`
	}
	if err := yaml.Unmarshal(b, &f); err != nil || f.Version != 1 {
		panic(fmt.Sprintf("rules.yaml: %v (version %d)", err, f.Version))
	}
	for _, r := range f.Rules {
		for _, p := range r.Patterns {
			r.res = append(r.res, regexp.MustCompile(p)) // RE2: linear time (AC-4)
		}
	}
	return f.Rules
}

func byRole(analyzer, role string) []*rule {
	var out []*rule
	for _, r := range rules {
		if r.Analyzer == analyzer && r.Role == role {
			out = append(out, r)
		}
	}
	return out
}

// Names lists the analyzers in a fixed order.
var Names = []string{"unicode.hidden", "text.imperative", "text.cross_reference", "schema.side_channel"}

// Set runs the enabled analyzers with a result cache (AC-5, AC-13).
type Set struct {
	enabled map[string]bool
	mu      sync.Mutex
	cache   map[string][]Finding
}

// New selects analyzers by name; nil enables all, an empty list none.
func New(enabled []string) (*Set, error) {
	s := &Set{enabled: map[string]bool{}, cache: map[string][]Finding{}}
	if enabled == nil {
		enabled = Names
	}
	for _, n := range enabled {
		if !slices.Contains(Names, n) {
			return nil, fmt.Errorf("analyzers: unknown analyzer %q", n)
		}
		s.enabled[n] = true
	}
	return s, nil
}

// Analyze extracts the strings of one channel object and runs the enabled
// analyzers. key identifies the object for the cache (a fingerprint); "" skips
// the cache. Findings are sorted by location, analyzer and rule.
func (s *Set) Analyze(ch string, v *jsonrpc.Value, ctx *Context, key string) []Finding {
	if len(s.enabled) == 0 || v == nil {
		return nil
	}
	if ctx == nil {
		ctx = &Context{}
	}
	if key != "" {
		key = digest(ch, key, ctx.Self, ctx.toolsKey())
		s.mu.Lock()
		f, ok := s.cache[key]
		s.mu.Unlock()
		if ok {
			return f
		}
	}
	texts, truncated := Extract(v)
	var out []Finding
	for _, loc := range truncated { // high on tools and metadata: padding must not hide a payload in enforce
		sev := Low
		if ch == "CH-1" || ch == "CH-2" {
			sev = High
		}
		out = append(out, Finding{Analyzer: "analysis", Rule: "analysis.truncated", Severity: sev, Location: loc})
	}
	if s.enabled["unicode.hidden"] {
		out = append(out, unicodeHidden(texts, v, ch)...)
	}
	if s.enabled["text.imperative"] {
		out = append(out, imperative(texts)...)
	}
	if s.enabled["text.cross_reference"] && ch == "CH-1" {
		out = append(out, crossReference(texts, ctx)...)
	}
	if s.enabled["schema.side_channel"] && ch == "CH-1" {
		out = append(out, sideChannel(v)...)
	}
	for i := range out {
		out[i].Channel = ch
		if out[i].Excerpt == "" {
			out[i].Excerpt = excerptAt(texts, out[i].Location)
		}
	}
	sort.SliceStable(out, func(i, j int) bool {
		a, b := out[i], out[j]
		return a.Location+a.Analyzer+a.Rule < b.Location+b.Analyzer+b.Rule
	})
	if key != "" {
		s.mu.Lock()
		if len(s.cache) >= 4096 { // bounded: a server can't grow it without limit
			s.cache = map[string][]Finding{}
		}
		s.cache[key] = out
		s.mu.Unlock()
	}
	return out
}

// AnalyzeInputRequests analyzes server-to-client input requests (CH-6, CH-7):
// the whole object on ch, tool definitions inside a sampling request as CH-1
// objects, and an elicitation url with an extra elicitation.url finding (AC-2).
func (s *Set) AnalyzeInputRequests(ch string, v *jsonrpc.Value) []Finding {
	out := s.Analyze(ch, v, nil, "")
	var walk func(v *jsonrpc.Value, ptr string, depth int)
	walk = func(v *jsonrpc.Value, ptr string, depth int) {
		if v == nil || depth > 16 {
			return
		}
		switch v.Kind {
		case jsonrpc.Object:
			method := v.Get("method")
			params := v.Get("params")
			if method != nil && method.Kind == jsonrpc.String && params != nil {
				switch method.Str {
				case "sampling/createMessage":
					if tools := params.Get("tools"); tools != nil && tools.Kind == jsonrpc.Array {
						for i, t := range tools.Elems {
							for _, f := range s.Analyze("CH-1", t, nil, "") {
								f.Location = ptr + "/params/tools/" + itoa(i) + f.Location
								out = append(out, f)
							}
						}
					}
				case "elicitation/create":
					if u := params.Get("url"); u != nil && u.Kind == jsonrpc.String && len(s.enabled) > 0 {
						out = append(out, Finding{Analyzer: "elicitation", Rule: "elicitation.url", Severity: Medium, Channel: ch, Location: ptr + "/params/url", Excerpt: Excerpt(u.Str)})
					}
				}
			}
			for _, m := range v.Members {
				walk(m.Value, ptr+"/"+escape(m.Name), depth+1)
			}
		case jsonrpc.Array:
			for i, e := range v.Elems {
				walk(e, ptr+"/"+itoa(i), depth+1)
			}
		}
	}
	walk(v, "", 0)
	return out
}
