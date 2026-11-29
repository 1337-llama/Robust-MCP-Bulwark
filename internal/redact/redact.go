// Package redact finds well-known secret formats and masks them visibly (spec
// 007, DESIGN.md §5.5). The rules are gitleaks' patterns, embedded as data.
package redact

import (
	_ "embed"
	"fmt"
	"regexp"
	"sort"
	"strings"

	"go.yaml.in/yaml/v3"
)

// Match is one secret in a decoded string.
type Match struct {
	Rule     string
	Severity string
	Start    int // byte offsets
	End      int
}

type rule struct {
	ID       string   `yaml:"id"`
	Severity string   `yaml:"severity"`
	Gitleaks []string `yaml:"gitleaks"`
	Patterns []string `yaml:"patterns"`
	res      []*regexp.Regexp
}

//go:embed rules.yaml
var rulesYAML []byte

var rules = func() []*rule {
	var f struct {
		Version int     `yaml:"version"`
		Rules   []*rule `yaml:"rules"`
	}
	if err := yaml.Unmarshal(rulesYAML, &f); err != nil || f.Version != 1 {
		panic(fmt.Sprintf("redact rules: %v", err))
	}
	for _, r := range f.Rules {
		for _, p := range r.Patterns {
			r.res = append(r.res, regexp.MustCompile(p)) // RE2: linear time
		}
	}
	return f.Rules
}()

// Rules lists the rule IDs in AC-1 order.
func Rules() []string {
	var out []string
	for _, r := range rules {
		out = append(out, r.ID)
	}
	return out
}

// Find returns non-overlapping matches: where rules overlap, the merged span
// takes the rule of the longest match, ties going to the earlier rule (AC-7).
func Find(s string) []Match {
	type cand struct {
		Match
		order int
	}
	var all []cand
	for order, r := range rules {
		for _, re := range r.res {
			for _, idx := range re.FindAllStringSubmatchIndex(s, -1) {
				start, end := idx[0], idx[1]
				if len(idx) >= 4 && idx[2] >= 0 { // group 1 only: trailing delimiters are not part of the secret
					start, end = idx[2], idx[3]
				}
				if end > start {
					all = append(all, cand{Match{r.ID, r.Severity, start, end}, order})
				}
			}
		}
	}
	sort.Slice(all, func(i, j int) bool {
		if all[i].Start != all[j].Start {
			return all[i].Start < all[j].Start
		}
		return all[i].End > all[j].End
	})
	var out []Match
	var best cand
	for i, c := range all {
		if i > 0 && c.Start < out[len(out)-1].End { // overlaps the current span
			last := &out[len(out)-1]
			if c.End > last.End {
				last.End = c.End
			}
			if l := c.End - c.Start; l > best.End-best.Start || (l == best.End-best.Start && c.order < best.order) {
				best = c
				last.Rule, last.Severity = c.Rule, c.Severity
			}
			continue
		}
		best = c
		out = append(out, c.Match)
	}
	return out
}

// Redact replaces every match with [REDACTED:<rule>] (AC-7, AC-9).
func Redact(s string) (string, []Match) {
	ms := Find(s)
	if len(ms) == 0 {
		return s, nil
	}
	var b strings.Builder
	prev := 0
	for _, m := range ms {
		b.WriteString(s[prev:m.Start])
		b.WriteString("[REDACTED:" + m.Rule + "]")
		prev = m.End
	}
	b.WriteString(s[prev:])
	return b.String(), ms
}
