// Package taint holds the session taint set and the operator's labels
// (DESIGN.md §5.12, spec 010). Labels come only from the configuration; the
// set only grows, for the life of the process.
package taint

import (
	"errors"
	"path"
	"slices"
	"strings"
	"sync"
)

// Labels an operator can give an item (spec 010 AC-1).
const (
	PrivateSource   = "private_source"
	UntrustedSource = "untrusted_source"
	EgressSink      = "egress_sink"
)

// Taint the session can hold.
const (
	Private   = "private"
	Untrusted = "untrusted"
)

var All = []string{PrivateSource, UntrustedSource, EgressSink}

// Labels is one server's labels: tool and prompt names, and resource URI patterns.
type Labels struct {
	Tools     map[string][]string `yaml:"tools"`
	Prompts   map[string][]string `yaml:"prompts"`
	Resources map[string][]string `yaml:"resources"`
}

// unlabeled is what an item without labels counts as (decision 52): it can be
// neither the injection path nor the way out without the check seeing it.
var unlabeled = []string{EgressSink, UntrustedSource}

// Notes For returns about a resource URI, for the audit record.
const (
	Unmatched = "unmatched" // none of the server's patterns match: a missed label fails open (AC-2)
	Ambiguous = "ambiguous" // dot segments or encoded separators: every label applies
)

// For returns the effective labels of the item a request names, sorted, and
// a note (Unmatched, Ambiguous or "") for a resource URI.
func (l Labels) For(method, item string) (labels []string, note string) {
	switch method {
	case "tools/call":
		labels = l.Tools[item]
	case "prompts/get":
		labels = l.Prompts[item]
	case "resources/read":
		if len(l.Resources) > 0 && ambiguous(item) { // the server may resolve it to any pattern, or to none
			labels = slices.Clone(unlabeled)
			for _, ls := range l.Resources {
				labels = append(labels, ls...)
			}
			note = Ambiguous
			break
		}
		for p, ls := range l.Resources {
			if Match(p, item) {
				labels = append(labels, ls...)
			}
		}
		if len(labels) == 0 && len(l.Resources) > 0 {
			note = Unmatched
		}
	}
	if len(labels) == 0 {
		return slices.Clone(unlabeled), note
	}
	labels = slices.Clone(labels)
	slices.Sort(labels)
	return slices.Compact(labels), note
}

// ambiguous reports a URI whose segments a server may resolve differently
// from a plain split: dot segments, or an encoded "/", "." or "\\".
func ambiguous(uri string) bool {
	for _, s := range strings.Split(uri, "/") {
		if s == "." || s == ".." {
			return true
		}
	}
	u := strings.ToLower(uri)
	return strings.Contains(u, "%2f") || strings.Contains(u, "%2e") || strings.Contains(u, "%5c") || strings.Contains(uri, "\\")
}

// Match matches a URI against a pattern segment by segment (split on "/"),
// with path.Match per segment; a final "**" matches one or more segments.
func Match(pattern, uri string) bool {
	ps, us := strings.Split(pattern, "/"), strings.Split(uri, "/")
	if ps[len(ps)-1] == "**" {
		ps = ps[:len(ps)-1]
		if len(us) <= len(ps) {
			return false
		}
		us = us[:len(ps)]
	}
	if len(ps) != len(us) {
		return false
	}
	for i := range ps {
		if ok, err := path.Match(ps[i], us[i]); !ok || err != nil {
			return false
		}
	}
	return true
}

// ValidPattern reports a malformed pattern: empty, a bad path.Match segment,
// or "**" anywhere but the last segment.
func ValidPattern(pattern string) error {
	if pattern == "" {
		return errors.New("empty pattern")
	}
	segs := strings.Split(pattern, "/")
	for i, s := range segs {
		if s == "**" && i != len(segs)-1 {
			return errors.New(`"**" must be the last segment`)
		}
		if _, err := path.Match(s, ""); err != nil {
			return err
		}
	}
	return nil
}

// Set is the session's taint, shared by every server of one process (AC-3).
type Set struct {
	mu  sync.Mutex
	has map[string]bool
}

// Add adds a label and reports whether it was new. Labels are never removed.
func (s *Set) Add(label string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.has[label] {
		return false
	}
	if s.has == nil {
		s.has = map[string]bool{}
	}
	s.has[label] = true
	return true
}

func (s *Set) Has(label string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.has[label]
}

// Sorted returns the labels held, sorted.
func (s *Set) Sorted() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]string, 0, len(s.has))
	for l := range s.has {
		out = append(out, l)
	}
	slices.Sort(out)
	return out
}
