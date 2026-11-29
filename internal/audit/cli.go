package audit

import (
	"bufio"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"time"
)

// Append adds one record to the chain file at path (the per-server CLI chain,
// audit/<server_id>/cli.jsonl; spec 005 AC-14), continuing from its last
// record. The caller holds the pin-store lock, so invocations never interleave.
func Append(path, keyPath string, now func() time.Time, r Record) error {
	key, err := loadKey(keyPath)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	prev, seq := Genesis, 0
	if f, err := os.Open(path); err == nil {
		sc := bufio.NewScanner(f)
		sc.Buffer(nil, 4<<20)
		for sc.Scan() {
			var last Record
			if json.Unmarshal(sc.Bytes(), &last) == nil {
				prev, seq = last.Hash, last.Seq
			} else {
				fmt.Fprintf(os.Stderr, "bulwark: warning: %s has an unreadable line after record %d; audit verify will report the chain broken there\n", path, seq)
			}
		}
		f.Close()
	}
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_APPEND, 0o600)
	if err != nil {
		return err
	}
	w := &Writer{f: f, key: key, prev: prev, seq: seq, now: now}
	if err := w.Write(r); err != nil {
		f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		f.Close()
		return err
	}
	return f.Close()
}
