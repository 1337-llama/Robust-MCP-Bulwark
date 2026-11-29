//go:build windows

package registry

import (
	"os"

	"golang.org/x/sys/windows"
)

// lock takes an exclusive LockFileEx lock on path, the Windows counterpart of
// flock. Windows releases it when the holder's handle closes, including when the
// process crashes, so a lock file left behind blocks nobody and is never broken.
func lock(path string) (func(), error) {
	f, err := os.OpenFile(path, os.O_RDWR|os.O_CREATE, 0o600)
	if err != nil {
		return nil, err
	}
	h := windows.Handle(f.Fd())
	ol := new(windows.Overlapped)
	if err := windows.LockFileEx(h, windows.LOCKFILE_EXCLUSIVE_LOCK, 0, 1, 0, ol); err != nil {
		f.Close()
		return nil, err
	}
	return func() { windows.UnlockFileEx(h, 0, 1, 0, ol); f.Close() }, nil
}

func devIno(os.FileInfo) (uint64, uint64) { return 0, 0 }

// syncDir: Windows can't sync a directory handle; NTFS journals the rename.
func syncDir(string) error { return nil }
