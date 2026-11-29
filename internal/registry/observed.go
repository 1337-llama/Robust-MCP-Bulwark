package registry

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"time"
)

// Observed is <state_dir>/pins/<server_id>.observed.json (spec 005 AC-1): what
// the gateway last saw. It is the gateway's only write path in warn and
// enforce mode; the pins file is written only by learn and the CLI (AC-2).
type Observed struct {
	SchemaVersion int                      `json:"schema_version"`
	ServerID      string                   `json:"server_id"`
	Command       *Command                 `json:"command,omitempty"`
	Metadata      *ObservedItem            `json:"metadata,omitempty"`
	Tools         map[string]*ObservedItem `json:"tools"`
	Duplicates    []string                 `json:"duplicates"`
	LimitExceeded bool                     `json:"limit_exceeded"`
}

// Command identifies what was launched (spec 003 AC-4).
type Command struct {
	Digest           string   `json:"digest"`
	Argv             []string `json:"argv"`
	Executable       string   `json:"executable"`
	ExecutableSHA256 string   `json:"executable_sha256"`
}

// ObservedItem is the latest definition of one tool or the metadata.
type ObservedItem struct {
	Fingerprint string            `json:"fingerprint"`
	Snapshot    json.RawMessage   `json:"snapshot"`
	FirstSeen   string            `json:"first_seen"`
	Findings    []ObservedFinding `json:"findings"`
}

// ObservedFinding is a current analyzer finding (spec 004), with its severity.
type ObservedFinding struct {
	Analyzer string `json:"analyzer"`
	Rule     string `json:"rule"`
	Severity string `json:"severity"`
	Location string `json:"location"`
}

// Limits of one recorded listing (AC-3).
const (
	MaxObservedTools = 1000
	MaxObservedBytes = 16 << 20
)

// ObservedStore reads and writes an observation file atomically under its own lock.
type ObservedStore struct{ Path string }

func (s ObservedStore) Load() (*Observed, error) {
	b, err := os.ReadFile(s.Path)
	if errors.Is(err, os.ErrNotExist) {
		return &Observed{SchemaVersion: 1, Tools: map[string]*ObservedItem{}, Duplicates: []string{}}, nil
	}
	if err != nil {
		return nil, err
	}
	var o Observed
	if err := json.Unmarshal(b, &o); err != nil {
		return nil, fmt.Errorf("observation file %s: %w", s.Path, err)
	}
	if o.SchemaVersion != 1 {
		return nil, fmt.Errorf("observation file %s: unsupported schema_version %d", s.Path, o.SchemaVersion)
	}
	if o.Tools == nil {
		o.Tools = map[string]*ObservedItem{}
	}
	return &o, nil
}

// Update applies fn under the lock and saves only if the content changed (AC-1).
func (s ObservedStore) Update(fn func(*Observed) error) error {
	if err := os.MkdirAll(filepath.Dir(s.Path), 0o700); err != nil {
		return err
	}
	unlock, err := lock(s.Path + ".lock")
	if err != nil {
		return err
	}
	defer unlock()
	o, err := s.Load()
	if err != nil {
		return err
	}
	before, _ := json.MarshalIndent(o, "", "  ")
	if err := fn(o); err != nil {
		return err
	}
	after, err := json.MarshalIndent(o, "", "  ")
	if err != nil || bytes.Equal(before, after) {
		return err
	}
	return writeAtomic(s.Path, append(after, '\n'))
}

// Listing is one complete tools/list result, in listing order.
type Listing struct {
	Names     []string
	Items     map[string]*ObservedItem // FirstSeen is filled in by ReplaceTools
	Duplicate map[string]bool
}

// ReplaceTools replaces the tool set with a complete listing, keeping
// first_seen for names that persist, and bounding what is recorded (AC-1, AC-3).
func (o *Observed) ReplaceTools(l Listing, now time.Time) {
	tools, size := map[string]*ObservedItem{}, 0
	o.LimitExceeded = false
	for _, name := range l.Names {
		it := l.Items[name]
		if it == nil || tools[name] != nil {
			continue
		}
		if size += len(it.Snapshot); len(tools) == MaxObservedTools || size > MaxObservedBytes {
			o.LimitExceeded = true // unrecorded tools stay unapproved; the next listing replaces the set
			break
		}
		cp := *it
		cp.FirstSeen = now.UTC().Format(time.RFC3339)
		if old := o.Tools[name]; old != nil && old.FirstSeen != "" {
			cp.FirstSeen = old.FirstSeen
		}
		tools[name] = &cp
	}
	o.Tools = tools
	o.Duplicates = []string{}
	for n := range l.Duplicate {
		o.Duplicates = append(o.Duplicates, n)
	}
	sort.Strings(o.Duplicates)
}
