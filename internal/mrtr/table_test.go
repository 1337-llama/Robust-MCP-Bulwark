package mrtr

import (
	"fmt"
	"testing"
	"time"
)

func keys(ks ...string) map[string]bool {
	m := map[string]bool{}
	for _, k := range ks {
		m[k] = true
	}
	return m
}

func str(s string) *string { return &s }

// Verifies: FR-035 (spec 006 AC-13, AC-14: record, TTL, eviction, matching, ambiguity, single use)
func TestTable(t *testing.T) {
	now := time.Unix(1000, 0)
	tb := &Table{Now: func() time.Time { return now }}
	tb.Record(Entry{Method: "tools/call", Target: "x", State: str("s1"), Keys: keys("api_key")})
	if _, ok := tb.Match("tools/call", "x", str("other"), nil); ok {
		t.Fatal("a different requestState must not match")
	}
	if e, ok := tb.Match("tools/call", "x", str("s1"), []string{"api_key", "extra"}); !ok || e.Keys["extra"] {
		t.Fatal("match by state")
	}
	if _, ok := tb.Match("tools/call", "x", str("s1"), nil); ok {
		t.Fatal("an entry answers one retry only")
	}
	tb.Record(Entry{Method: "tools/call", Target: "x", Keys: keys("a", "b")})
	if _, ok := tb.Match("tools/call", "x", nil, []string{"a", "c"}); ok {
		t.Fatal("keys not covered")
	}
	if _, ok := tb.Match("tools/call", "y", nil, []string{"a"}); ok {
		t.Fatal("another target")
	}
	tb.Record(Entry{Method: "tools/call", Target: "x", Keys: keys("a")})
	if _, ok := tb.Match("tools/call", "x", nil, []string{"a"}); ok {
		t.Fatal("two state-less entries with different key sets are ambiguous")
	}
	tb = &Table{Now: func() time.Time { return now }}
	tb.Record(Entry{Method: "prompts/get", Target: "p", Keys: keys("a")})
	now = now.Add(TTL + time.Second)
	if _, ok := tb.Match("prompts/get", "p", nil, []string{"a"}); ok {
		t.Fatal("expired")
	}
	for i := 0; i < Size+1; i++ {
		tb.Record(Entry{Method: "tools/call", Target: fmt.Sprint(i), State: str("s"), Keys: keys()})
	}
	if _, ok := tb.Match("tools/call", "0", str("s"), nil); ok {
		t.Fatal("the oldest entry is evicted at 65")
	}
	if _, ok := tb.Match("tools/call", "64", str("s"), nil); !ok {
		t.Fatal("the newest entry stays")
	}
}
