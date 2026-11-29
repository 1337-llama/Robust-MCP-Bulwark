package registry

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"testing"
	"time"
)

func listing(names ...string) Listing {
	l := Listing{Items: map[string]*ObservedItem{}, Duplicate: map[string]bool{}}
	for _, n := range names {
		l.Names = append(l.Names, n)
		l.Items[n] = &ObservedItem{Fingerprint: "sha256:" + n, Snapshot: json.RawMessage(`{"name":"` + n + `"}`), Findings: []ObservedFinding{}}
	}
	return l
}

// Verifies: FR-021 (spec 005 AC-1, AC-3: replace per listing, first_seen kept, write only on change, bounded)
func TestObservedStore(t *testing.T) {
	s := ObservedStore{Path: filepath.Join(t.TempDir(), "pins", "s.observed.json")}
	t0, t1 := time.Unix(100, 0), time.Unix(200, 0)
	if err := s.Update(func(o *Observed) error { o.ReplaceTools(listing("a", "b"), t0); return nil }); err != nil {
		t.Fatal(err)
	}
	fi1, _ := os.Stat(s.Path)
	time.Sleep(10 * time.Millisecond)
	s.Update(func(o *Observed) error { o.ReplaceTools(listing("a", "b"), t1); return nil })
	if fi2, _ := os.Stat(s.Path); !fi2.ModTime().Equal(fi1.ModTime()) {
		t.Error("an unchanged listing must not rewrite the file")
	}
	s.Update(func(o *Observed) error { o.ReplaceTools(listing("a", "c"), t1); return nil })
	o, _ := s.Load()
	if len(o.Tools) != 2 || o.Tools["b"] != nil || o.Tools["a"].FirstSeen != t0.UTC().Format(time.RFC3339) || o.Tools["c"].FirstSeen != t1.UTC().Format(time.RFC3339) {
		t.Fatalf("replace: %+v", o.Tools)
	}
	var many []string
	for i := 0; i < MaxObservedTools+1; i++ {
		many = append(many, fmt.Sprintf("t%04d", i))
	}
	s.Update(func(o *Observed) error { o.ReplaceTools(listing(many...), t1); return nil })
	if o, _ := s.Load(); len(o.Tools) != MaxObservedTools || !o.LimitExceeded || o.Tools["t0000"] == nil || o.Tools["t1000"] != nil {
		t.Fatalf("bounded: %d tools, limit %v", len(o.Tools), o.LimitExceeded)
	}
	s.Update(func(o *Observed) error { o.ReplaceTools(listing("x", "y", "z"), t1); return nil })
	if o, _ := s.Load(); len(o.Tools) != 3 || o.LimitExceeded {
		t.Fatal("the next listing replaces an oversized one")
	}
	if fi, _ := os.Stat(s.Path); runtime.GOOS != "windows" && fi.Mode().Perm() != 0o600 { // Windows has no Unix mode bits
		t.Errorf("mode %v", fi.Mode().Perm())
	}
}
