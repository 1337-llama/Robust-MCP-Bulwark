package registry

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// File is the pin store for one server (DESIGN.md §6.4). Version 2 adds
// prompts and resource templates (spec 014 AC-2); a version 1 file is read
// with both empty and saved as version 2, so the upgrade is one-way.
type File struct {
	SchemaVersion     int             `json:"schema_version"`
	ServerID          string          `json:"server_id"`
	CommandDigest     string          `json:"command_digest"`
	Metadata          *Pin            `json:"metadata,omitempty"`
	Tools             map[string]*Pin `json:"tools"`
	Prompts           map[string]*Pin `json:"prompts"`            // by name
	ResourceTemplates map[string]*Pin `json:"resource_templates"` // by uriTemplate
	read              int             // the version read from disk; 0 for a new store
}

// Store is <state_dir>/pins/<server_id>.json, written atomically under an
// advisory lock (AC-6).
type Store struct{ Path string }

// Identity changes whenever the file is replaced or rewritten; the gateway
// compares it to notice out-of-band changes (AC-16a).
type Identity struct {
	Dev, Ino  uint64
	Size      int64
	ModTimeNs int64
}

func (s Store) Identity() (Identity, error) {
	fi, err := os.Stat(s.Path)
	if err != nil {
		return Identity{}, err
	}
	id := Identity{Size: fi.Size(), ModTimeNs: fi.ModTime().UnixNano()}
	id.Dev, id.Ino = devIno(fi)
	return id, nil
}

// Load reads the store; a missing file is an empty store.
func (s Store) Load() (*File, error) {
	b, err := os.ReadFile(s.Path)
	var f File
	switch {
	case errors.Is(err, os.ErrNotExist):
		f.SchemaVersion = 2
	case err != nil:
		return nil, err
	default:
		if err := json.Unmarshal(b, &f); err != nil {
			return nil, fmt.Errorf("pin store %s: %w", s.Path, err)
		}
		if f.SchemaVersion != 1 && f.SchemaVersion != 2 {
			return nil, fmt.Errorf("pin store %s: unsupported schema_version %d", s.Path, f.SchemaVersion)
		}
		f.read, f.SchemaVersion = f.SchemaVersion, 2 // saved as version 2 from now on
	}
	for _, m := range []*map[string]*Pin{&f.Tools, &f.Prompts, &f.ResourceTemplates} {
		if *m == nil {
			*m = map[string]*Pin{}
		}
	}
	return &f, nil
}

// Update loads the store under the lock, applies fn, and saves atomically
// (temp file + rename, mode 0600), so concurrent writers never lose updates.
func (s Store) Update(fn func(*File) error) error { return s.UpdateThen(fn, nil) }

// UpdateThen is Update with a hook that runs under the lock after fn and
// before the save. An error from before aborts the save: the CLI writes its
// audit record there, so no approval takes effect without one (spec 005 AC-14).
func (s Store) UpdateThen(fn func(*File) error, before func() error) error {
	if err := os.MkdirAll(filepath.Dir(s.Path), 0o700); err != nil {
		return err
	}
	unlock, err := lock(s.Path + ".lock")
	if err != nil {
		return fmt.Errorf("pin store lock: %w", err)
	}
	defer unlock()
	f, err := s.Load()
	if err != nil {
		return err
	}
	if err := fn(f); err != nil {
		return err
	}
	f.SchemaVersion = 2 // whatever fn did: a saved store is always version 2
	b, err := json.MarshalIndent(f, "", "  ")
	if err != nil {
		return err
	}
	if before != nil {
		if err := before(); err != nil {
			return err
		}
	}
	if f.read == 1 { // DESIGN.md §9: keep the version 1 file before the one-way upgrade
		if err := backupOnce(s.Path, s.Path+".v1.bak"); err != nil {
			return fmt.Errorf("pin store backup: %w", err)
		}
	}
	return writeAtomic(s.Path, append(b, '\n'))
}

// writeAtomic writes b to path through a synced temp file and a rename, mode
// 0600, then syncs the directory so the rename survives a crash. The caller
// holds the lock, so any temp file still there was left by a crashed writer.
func writeAtomic(path string, b []byte) error {
	dir, prefix := filepath.Dir(path), "."+filepath.Base(path)+"-"
	if stale, _ := filepath.Glob(filepath.Join(dir, globEscape(prefix)+"*")); len(stale) > 0 {
		for _, f := range stale {
			// Only CreateTemp's own names (prefix + digits): ".a.json-" must never
			// match ".a.json-b.json-123", another store's in-flight temp file.
			if rest := strings.TrimPrefix(filepath.Base(f), prefix); rest != "" && strings.Trim(rest, "0123456789") == "" {
				os.Remove(f)
			}
		}
	}
	tmp, err := os.CreateTemp(dir, prefix+"*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	if _, err := tmp.Write(b); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Chmod(tmp.Name(), 0o600); err != nil {
		return err
	}
	if err := os.Rename(tmp.Name(), path); err != nil {
		return err
	}
	return syncDir(dir)
}

// backupOnce copies path to bak atomically, unless bak already exists.
func backupOnce(path, bak string) error {
	if _, err := os.Lstat(bak); err == nil {
		return nil
	}
	b, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	return writeAtomic(bak, b)
}

func globEscape(s string) string {
	return strings.NewReplacer(`\`, `\\`, "*", `\*`, "?", `\?`, "[", `\[`).Replace(s)
}

// Approve records the current definition as approved (learn mode and the CLI
// only: AC-7). A rejected pin is never changed by learn mode.
func Approve(f *File, name string, fingerprint string, snapshot any, findings []Finding, now time.Time) {
	ApproveIn(f.Tools, name, fingerprint, snapshot, findings, now)
}

// ApproveIn is Approve for the pins of any kind (spec 014).
func ApproveIn(pins map[string]*Pin, name string, fingerprint string, snapshot any, findings []Finding, now time.Time) {
	p := pins[name]
	if p == nil {
		p = &Pin{ExcludeFields: []string{}, FindingsAtApproval: []Finding{}}
		pins[name] = p
	}
	p.Fingerprint, p.Snapshot, p.Status = fingerprint, snapshot, "approved"
	p.ApprovedAt = now.UTC().Format(time.RFC3339)
	p.FindingsAtApproval = append([]Finding{}, findings...) // always replaced: nil means none accepted
}
