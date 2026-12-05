package main

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"time"

	"github.com/1337-llama/robust-mcp-bulwark/internal/audit"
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
	if *serverID != "" && !validServerID(*serverID) { // it becomes a glob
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
		syncFile(f) // AC-2: an anchored record can't be lost in a crash afterwards
		fh, err := os.Open(f)
		if err != nil {
			fmt.Fprintf(stderr, "BROKEN %s: %s\n", termsafe.String(stream), termsafe.String(err.Error()))
			code = 3
			continue
		}
		n, head, err := audit.Head(fh)
		fh.Close()
		var broken *audit.ErrBroken
		switch {
		case err != nil && n == 0 && !errors.As(err, &broken):
			continue // an empty file: nothing to anchor (AC-3)
		case err != nil:
			fmt.Fprintf(stderr, "BROKEN %s: %s\n", termsafe.String(stream), termsafe.String(err.Error()))
			code = 3
			continue
		}
		a := audit.Anchor{At: time.Now().UTC().Format(time.RFC3339), Head: head, Records: n, Stream: stream}
		fmt.Fprintf(stdout, "%s\n", a.Line())
	}
	return code
}

// syncFile flushes a file, and on Unix its directory, to disk. It opens the
// file for appending and writes nothing, which works on every supported OS.
func syncFile(path string) {
	if f, err := os.OpenFile(path, os.O_WRONLY|os.O_APPEND, 0); err == nil {
		f.Sync()
		f.Close()
	}
	if runtime.GOOS != "windows" { // Windows can't open a directory to sync it
		if d, err := os.Open(filepath.Dir(path)); err == nil {
			d.Sync()
			d.Close()
		}
	}
}
