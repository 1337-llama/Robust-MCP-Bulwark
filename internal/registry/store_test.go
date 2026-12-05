package registry

import (
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"
)

// Verifies: FR-021 (AC-6: format round trip, atomic save, mode 0600, no lost updates with concurrent writers)
func TestStore(t *testing.T) {
	s := Store{Path: filepath.Join(t.TempDir(), "pins", "fs.json")}
	f, err := s.Load()
	if err != nil || len(f.Tools) != 0 {
		t.Fatalf("empty store: %v %v", f, err)
	}
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			err := s.Update(func(f *File) error {
				f.ServerID = "fs"
				Approve(f, fmt.Sprintf("tool_%d", i), "sha256:x", map[string]any{"name": i}, nil, time.Unix(0, 0))
				return nil
			})
			if err != nil {
				t.Error(err)
			}
		}(i)
	}
	wg.Wait()
	f, err = s.Load()
	if err != nil || len(f.Tools) != 8 || f.SchemaVersion != 2 || f.Tools["tool_3"].Status != "approved" {
		t.Fatalf("lost updates: %d tools, %v", len(f.Tools), err)
	}
	if fi, _ := os.Stat(s.Path); runtime.GOOS != "windows" && fi.Mode().Perm() != 0o600 { // Windows has no Unix mode bits
		t.Errorf("mode %v", fi.Mode().Perm())
	}
	id1, _ := s.Identity()
	s.Update(func(f *File) error { f.CommandDigest = "sha256:y"; return nil })
	if id2, _ := s.Identity(); id1 == id2 {
		t.Error("identity must change when the store is rewritten")
	}
	// A failing update leaves the store untouched (crash simulation: no partial file).
	before, _ := os.ReadFile(s.Path)
	s.Update(func(f *File) error { f.Tools = nil; return fmt.Errorf("crash") })
	if after, _ := os.ReadFile(s.Path); string(after) != string(before) {
		t.Error("a failed update changed the store")
	}
	for _, v := range []string{"0", "3"} {
		os.WriteFile(s.Path, []byte(`{"schema_version":`+v+`}`), 0o600)
		if _, err := s.Load(); err == nil {
			t.Errorf("schema_version %s accepted", v)
		}
	}
}

// Verifies: FR-048 (spec 014 AC-2: a version 1 store reads with empty prompt
// and template maps and is saved as version 2; version 2 round-trips)
func TestStoreV2(t *testing.T) {
	s := Store{Path: filepath.Join(t.TempDir(), "fs.json")}
	os.WriteFile(s.Path, []byte(`{"schema_version":1,"server_id":"fs","command_digest":"sha256:c","tools":{"read":{"fingerprint":"sha256:r","status":"approved"}}}`), 0o600)
	f, err := s.Load()
	if err != nil || f.Prompts == nil || f.ResourceTemplates == nil || len(f.Prompts)+len(f.ResourceTemplates) != 0 || f.Tools["read"] == nil {
		t.Fatalf("v1: %+v %v", f, err)
	}
	s.Update(func(f *File) error {
		f.SchemaVersion = 1 // as v0.1 code paths did: the save is version 2 anyway
		f.Prompts["summarize"] = &Pin{Fingerprint: "sha256:p", Status: "approved"}
		f.ResourceTemplates["notes://{id}"] = &Pin{Fingerprint: "sha256:t", Status: "approved"}
		return nil
	})
	if bak, err := os.ReadFile(s.Path + ".v1.bak"); err != nil || !strings.HasPrefix(string(bak), `{"schema_version":1,`) {
		t.Errorf("no copy of the version 1 file: %q %v", bak, err)
	}
	b, _ := os.ReadFile(s.Path)
	for _, want := range []string{`"schema_version": 2`, `"prompts": {`, `"resource_templates": {`, `"notes://{id}"`} {
		if !strings.Contains(string(b), want) {
			t.Errorf("saved store lacks %s:\n%s", want, b)
		}
	}
	if f, err := s.Load(); err != nil || f.Prompts["summarize"].Fingerprint != "sha256:p" || f.ResourceTemplates["notes://{id}"].Status != "approved" || f.Tools["read"] == nil {
		t.Fatalf("v2 round trip: %+v %v", f, err)
	}
	s.Update(func(f *File) error { f.ServerID = "fs2"; return nil })
	if bak, _ := os.ReadFile(s.Path + ".v1.bak"); !strings.HasPrefix(string(bak), `{"schema_version":1,`) {
		t.Error("a version 2 save must not touch the backup")
	}
	os.Remove(s.Path)
	if f, err := s.Load(); err != nil || f.SchemaVersion != 2 || f.Prompts == nil || f.ResourceTemplates == nil {
		t.Errorf("a new store: %+v %v", f, err)
	}
}

// Verifies: FR-021 (AC-14: re-approval replaces findings_at_approval; nil means none accepted)
func TestApproveReplacesFindings(t *testing.T) {
	f := &File{Tools: map[string]*Pin{}}
	Approve(f, "t", "sha256:a", nil, []Finding{{"a", "r", "/description"}}, time.Unix(0, 0))
	Approve(f, "t", "sha256:b", nil, nil, time.Unix(0, 0))
	if got := f.Tools["t"].FindingsAtApproval; got == nil || len(got) != 0 {
		t.Errorf("got %v, want an empty list", got)
	}
}

// Verifies: FR-021 (spec 003 AC-6: a temp file left by a crashed writer is cleared by the next save)
func TestStaleTempCleared(t *testing.T) {
	s := Store{Path: filepath.Join(t.TempDir(), "pins", "s.json")}
	s.Update(func(*File) error { return nil })
	stale := filepath.Join(filepath.Dir(s.Path), ".s.json-123456")
	os.WriteFile(stale, []byte("half"), 0o600)
	if err := s.Update(func(*File) error { return nil }); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(stale); !os.IsNotExist(err) {
		t.Fatal("the stale temp file is still there")
	}
	other := filepath.Join(filepath.Dir(s.Path), ".s.json-b.json-12345") // the in-flight temp file of server "s.json-b"
	os.WriteFile(other, []byte("x"), 0o600)
	s.Update(func(*File) error { return nil })
	if _, err := os.Stat(other); err != nil {
		t.Fatal("another store's temp file was removed")
	}
}

// Verifies: FR-021 (spec 003 AC-6: the lock is exclusive, and a lock file left by a
// crashed process blocks nobody, so there is no stale lock to break and no race in breaking it)
func TestLock(t *testing.T) {
	path := filepath.Join(t.TempDir(), "s.json.lock")
	os.WriteFile(path, nil, 0o600) // left by a crashed holder a moment ago
	start := time.Now()
	unlock, err := lock(path)
	if err != nil || time.Since(start) > time.Second {
		t.Fatalf("a leftover lock file blocked: %v after %v", err, time.Since(start))
	}
	got := make(chan func())
	go func() {
		u, err := lock(path)
		if err != nil {
			t.Error(err)
		}
		got <- u
	}()
	select {
	case <-got:
		t.Fatal("a second holder took a held lock")
	case <-time.After(200 * time.Millisecond):
	}
	unlock()
	select {
	case u := <-got:
		u()
	case <-time.After(5 * time.Second):
		t.Fatal("the lock was not handed over after unlock")
	}
}
