//go:build windows

package registry

import (
	"errors"
	"os"
	"time"
)

// staleLock: a writer holds the lock for milliseconds, so a lock file this old
// was left by a crashed process and would otherwise block every later write.
const staleLock = 30 * time.Second

// Windows is best-effort (NFR-010): an exclusive-create lock file.
func lock(path string) (func(), error) {
	for i := 0; i < 500; i++ {
		f, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL, 0o600)
		if err == nil {
			f.Close()
			return func() { os.Remove(path) }, nil
		}
		if !errors.Is(err, os.ErrExist) {
			return nil, err
		}
		if fi, serr := os.Stat(path); serr == nil && time.Since(fi.ModTime()) > staleLock {
			os.Remove(path)
			continue
		}
		time.Sleep(10 * time.Millisecond)
	}
	return nil, errors.New("timed out waiting for the pin store lock")
}

func devIno(os.FileInfo) (uint64, uint64) { return 0, 0 }

// syncDir: Windows can't sync a directory handle; NTFS journals the rename.
func syncDir(string) error { return nil }
