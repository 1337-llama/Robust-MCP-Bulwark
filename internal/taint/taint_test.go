package taint

import (
	"reflect"
	"testing"
)

// Verifies: FR-042 (spec 010 AC-1: segment matching, * within one segment, a final ** takes the rest)
func TestMatch(t *testing.T) {
	for _, c := range []struct {
		pattern, uri string
		want         bool
	}{
		{"notes://private/*", "notes://private/a.md", true},
		{"notes://private/*", "notes://private/2026/q3.md", false}, // * stays within one segment
		{"notes://private/**", "notes://private/2026/q3.md", true},
		{"notes://private/**", "notes://private/a.md", true},
		{"notes://private/**", "notes://private", false}, // ** needs one or more segments
		{"notes://private/**", "notes://public/a.md", false},
		{"notes://*/a.md", "notes://x/a.md", true},
		{"notes://exact", "notes://exact", true},
		{"notes://exact", "notes://exact/", false},
	} {
		if got := Match(c.pattern, c.uri); got != c.want {
			t.Errorf("Match(%q, %q) = %v, want %v", c.pattern, c.uri, got, c.want)
		}
	}
}

// Verifies: FR-042 (spec 010 AC-1: invalid patterns)
func TestValidPattern(t *testing.T) {
	for p, want := range map[string]bool{
		"notes://private/**": true, "notes://*/x": true, "notes://[a-": false, "notes://**/x": false, "": false,
	} {
		if got := ValidPattern(p) == nil; got != want {
			t.Errorf("ValidPattern(%q) ok = %v, want %v", p, got, want)
		}
	}
}

// Verifies: FR-042 (spec 010 AC-2: effective labels, the unlabeled default, the union, unmatched URIs)
func TestLabelsFor(t *testing.T) {
	l := Labels{
		Tools:     map[string][]string{"read_note": {PrivateSource}},
		Prompts:   map[string][]string{"brief": {UntrustedSource}},
		Resources: map[string][]string{"notes://private/**": {PrivateSource}, "notes://*/shared.md": {UntrustedSource}},
	}
	unlabeled := []string{EgressSink, UntrustedSource}
	all := []string{EgressSink, PrivateSource, UntrustedSource}
	for _, c := range []struct {
		method, item string
		want         []string
		note         string
	}{
		{"tools/call", "read_note", []string{PrivateSource}, ""},
		{"tools/call", "send", unlabeled, ""},
		{"prompts/get", "brief", []string{UntrustedSource}, ""},
		{"prompts/get", "other", unlabeled, ""},
		{"resources/read", "notes://private/2026/q3.md", []string{PrivateSource}, ""},
		{"resources/read", "notes://private/shared.md", []string{PrivateSource, UntrustedSource}, ""}, // the union
		{"resources/read", "notes://public/2026/x.md", unlabeled, Unmatched},                          // patterns exist, none match
		{"resources/read", "notes://public/../private/x", all, Ambiguous},                             // dot segments: every pattern's labels
		{"resources/read", "notes://public/a%2F..%2Fprivate", all, Ambiguous},
		{"resources/read", "notes://x/./shared.md", all, Ambiguous},
	} {
		got, note := l.For(c.method, c.item)
		if !reflect.DeepEqual(got, c.want) || note != c.note {
			t.Errorf("For(%s, %s) = %v, %q; want %v, %q", c.method, c.item, got, note, c.want, c.note)
		}
	}
	if _, note := (Labels{}).For("resources/read", "notes://x/../y"); note != "" {
		t.Error("a server with no patterns has nothing to note")
	}
}

// Verifies: FR-042 (spec 010 AC-3: one set, labels only ever added)
func TestSet(t *testing.T) {
	var s Set
	if s.Has(Private) || len(s.Sorted()) != 0 {
		t.Fatal("a new set must be empty")
	}
	if !s.Add(Untrusted) || s.Add(Untrusted) {
		t.Error("Add must report only a new label")
	}
	s.Add(Private)
	if !s.Has(Private) || !s.Has(Untrusted) || !reflect.DeepEqual(s.Sorted(), []string{"private", "untrusted"}) {
		t.Errorf("set %v", s.Sorted())
	}
}
