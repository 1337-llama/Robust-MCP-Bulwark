package main

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"github.com/1337-llama/robust-mcp-bulwark/internal/audit"
	"github.com/1337-llama/robust-mcp-bulwark/internal/state"
	"github.com/1337-llama/robust-mcp-bulwark/internal/termsafe"
)

// checkpoint is `bulwark audit checkpoint` (spec 013 AC-1 to AC-3): one
// anchor line per audit file, for the operator to keep where the agent and
// its servers can't write.
func checkpoint(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("checkpoint", flag.ContinueOnError)
	fs.SetOutput(stderr)
	serverID := fs.String("server-id", "", "anchor only this server's logs")
	stateDir := fs.String("state-dir", defaultStateDir(), "state directory")
	if fs.Parse(args) != nil || fs.NArg() != 0 {
		return 2
	}
	if *serverID != "" && !state.ValidServerID(*serverID) { // it becomes a glob
		fmt.Fprintln(stderr, "bulwark: audit: invalid --server-id")
		return 2
	}
	files := auditFiles(*stateDir, *serverID)
	if len(files) == 0 {
		fmt.Fprintln(stderr, "bulwark: no audit files found")
		return 1
	}
	code := 0
	for _, f := range files {
		stream := filepath.Base(filepath.Dir(f)) + "/" + filepath.Base(f)
		bad := func(err error) {
			fmt.Fprintf(stderr, "BROKEN %s: %s\n", termsafe.String(stream), termsafe.String(err.Error()))
			code = 3
		}
		info, err := os.Stat(f)
		if err != nil {
			bad(err)
			continue
		}
		// AC-2: sync, then read only what the sync covered; a record a running
		// gateway appends meanwhile is cut, and a cut last line is never anchored.
		if err := syncFile(f); err != nil {
			bad(fmt.Errorf("sync: %w", err))
			continue
		}
		fh, err := os.Open(f)
		if err != nil {
			bad(err)
			continue
		}
		n, head, err := audit.Head(io.LimitReader(fh, info.Size()))
		fh.Close()
		if errors.Is(err, audit.ErrEmpty) {
			continue // nothing to anchor (AC-3)
		}
		if err != nil {
			bad(err)
			continue
		}
		a := audit.Anchor{At: time.Now().UTC().Format(time.RFC3339), Head: head, Records: n, Stream: stream}
		fmt.Fprintf(stdout, "%s\n", a.Line())
	}
	return code
}

// syncFile flushes a file, and on Unix its directory, to disk. It opens the
// file for appending and writes nothing, which works on every supported OS.
func syncFile(path string) error {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_APPEND, 0)
	if err != nil {
		return err
	}
	err = f.Sync()
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err != nil || runtime.GOOS == "windows" { // Windows can't open a directory to sync it
		return err
	}
	d, err := os.Open(filepath.Dir(path))
	if err != nil {
		return err
	}
	defer d.Close()
	return d.Sync()
}

const anchorNote = "note: records after a file's newest anchor, and files created after it, are protected only by the chain (AR-6)"

// readAnchors parses an anchor file (spec 013 AC-4), keeping only the lines
// for serverID when it is set.
func readAnchors(path, serverID string) ([]audit.Anchor, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	all, err := audit.ParseAnchors(f)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	var as []audit.Anchor
	for _, a := range all {
		if serverID == "" || strings.HasPrefix(a.Stream, serverID+"/") {
			as = append(as, a)
		}
	}
	return as, nil
}

// notAnchored marks a chain line whose file no anchor names (AC-6).
func notAnchored(anchorFile string, anchors []audit.Anchor, path string) string {
	if anchorFile == "" {
		return ""
	}
	stream := filepath.Base(filepath.Dir(path)) + "/" + filepath.Base(path)
	for _, a := range anchors {
		if a.Stream == stream {
			return ""
		}
	}
	return " (not anchored)"
}

// checkAnchors prints one result per anchor (AC-5) and returns 3 if any is
// not ANCHOR-OK. It opens audit/<id>/<file> under the state directory and
// follows no symbolic link for the directory or the file (AC-8).
func checkAnchors(stateDir string, anchors []audit.Anchor, stdout io.Writer) int {
	code := 0
	for _, a := range anchors {
		s := termsafe.String(a.Stream) // already validated; safe anyway
		n, total, ok, err := checkAnchor(stateDir, a)
		switch {
		case errors.Is(err, fs.ErrNotExist):
			fmt.Fprintf(stdout, "MISSING %s\n", s)
		case err != nil:
			fmt.Fprintf(stdout, "MISSING %s: %s\n", s, termsafe.String(err.Error()))
		case n < a.Records:
			fmt.Fprintf(stdout, "TRUNCATED %s: %d records, anchor has %d\n", s, n, a.Records)
		case !ok:
			fmt.Fprintf(stdout, "MISMATCH %s: record %d differs from the anchor\n", s, a.Records)
		default:
			fmt.Fprintf(stdout, "ANCHOR-OK %s (%d anchored, %d total)\n", s, a.Records, total)
			continue
		}
		code = 3
	}
	return code
}

var errNotRegular = errors.New("not a regular file")

func checkAnchor(stateDir string, a audit.Anchor) (n, total int, ok bool, err error) {
	// Every path is opened through a Root at audit/, so nothing outside it is
	// read whatever is swapped in meanwhile; Lstat refuses symbolic links, and
	// SameFile, a file swapped after the Lstat.
	root, err := os.OpenRoot(filepath.Join(stateDir, "audit"))
	if err != nil {
		return 0, 0, false, err
	}
	defer root.Close()
	id, name, _ := strings.Cut(a.Stream, "/")
	if di, err := root.Lstat(id); err != nil || !di.IsDir() {
		if err == nil {
			err = errNotRegular // a symbolic link, or not a directory
		}
		return 0, 0, false, err
	}
	path := id + "/" + name
	fi, err := root.Lstat(path)
	if err == nil && !fi.Mode().IsRegular() {
		err = errNotRegular
	}
	if err != nil {
		return 0, 0, false, err
	}
	f, err := root.Open(path)
	if err != nil {
		return 0, 0, false, err
	}
	defer f.Close()
	if oi, err := f.Stat(); err != nil || !os.SameFile(fi, oi) { // swapped since the Lstat
		return 0, 0, false, errNotRegular
	}
	if n, ok, err = audit.Check(f, a); err != nil {
		return 0, 0, false, err
	}
	if _, err = f.Seek(0, io.SeekStart); err != nil {
		return 0, 0, false, err
	}
	total, _ = audit.Verify(f) // complete, chain-valid records; a break is on its BROKEN line
	return n, total, ok, nil
}
