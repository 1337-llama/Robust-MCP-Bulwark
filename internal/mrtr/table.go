// Package mrtr tracks the input requests a server made, so a client's retry
// can be checked against them (spec 006 AC-13, AC-14; DESIGN.md §5.7).
package mrtr

import (
	"maps"
	"slices"
	"sync"
	"time"
)

const (
	Size = 64
	TTL  = 10 * time.Minute
)

// Entry is one input_required result the server sent.
type Entry struct {
	Method, Target string
	State          *string // requestState, or nil when absent
	Keys           map[string]bool
	At             time.Time
}

// Table is bounded (64 entries, oldest evicted) with a TTL; Now is injectable.
type Table struct {
	Now     func() time.Time
	mu      sync.Mutex
	entries []*Entry
}

func (t *Table) expire() {
	cut := t.Now().Add(-TTL)
	t.entries = slices.DeleteFunc(t.entries, func(e *Entry) bool { return e.At.Before(cut) })
}

// Record adds an entry, evicting the oldest beyond Size.
func (t *Table) Record(e Entry) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.expire()
	e.At = t.Now()
	t.entries = append(t.entries, &e)
	if len(t.entries) > Size {
		t.entries = t.entries[len(t.entries)-Size:]
	}
}

// Match finds and removes the entry a retry answers (AC-14): by exact
// requestState when the retry has one; otherwise the most recent state-less
// entry whose keys include every answered key, unless two such entries have
// different key sets (ambiguous, so unmatched).
func (t *Table) Match(method, target string, state *string, keys []string) (*Entry, bool) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.expire()
	pick := -1
	for i := len(t.entries) - 1; i >= 0; i-- {
		e := t.entries[i]
		if e.Method != method || e.Target != target {
			continue
		}
		if state != nil {
			if e.State != nil && *e.State == *state {
				pick = i
				break
			}
			continue
		}
		if e.State != nil || !covers(e.Keys, keys) {
			continue
		}
		if pick >= 0 && !maps.Equal(t.entries[pick].Keys, e.Keys) {
			return nil, false // ambiguous
		}
		if pick < 0 {
			pick = i
		}
	}
	if pick < 0 {
		return nil, false
	}
	e := t.entries[pick]
	t.entries = slices.Delete(t.entries, pick, pick+1) // single use
	return e, true
}

func covers(have map[string]bool, keys []string) bool {
	for _, k := range keys {
		if !have[k] {
			return false
		}
	}
	return true
}
