//go:build windows

package registry

import (
	"errors"
	"os"
	"time"
)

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
		time.Sleep(10 * time.Millisecond)
	}
	return nil, errors.New("timed out waiting for the pin store lock")
}

func devIno(os.FileInfo) (uint64, uint64) { return 0, 0 }
