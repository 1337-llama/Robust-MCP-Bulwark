package audit

import (
	"errors"
	"io"
	"os"
	"strings"
	"testing"
)

// Verifies: FR-047 (spec 013 AC-1, AC-2: Head counts complete records only, and
// Verify agrees; the anchor line is RFC 8785 JSON with the four fields in order)
func TestHead(t *testing.T) {
	path, _ := writeChain(t, 3)
	b, _ := os.ReadFile(path)
	lines := strings.SplitAfter(strings.TrimSuffix(string(b), "\n"), "\n")
	n, head, err := Head(strings.NewReader(string(b)))
	if err != nil || n != 3 || !strings.Contains(lines[2], `"hash":"`+head+`"`) {
		t.Fatalf("head %d %q %v", n, head, err)
	}
	partial := lines[0] + lines[1] + strings.TrimSuffix(lines[2], "\n") // record 3 still being written
	if n, head, err := Head(strings.NewReader(partial)); err != nil || n != 2 || !strings.Contains(lines[1], head) {
		t.Errorf("partial last line: %d %q %v", n, head, err)
	}
	if n, err := Verify(strings.NewReader(partial)); err != nil || n != 2 {
		t.Errorf("Verify must agree on a partial last line: %d %v", n, err)
	}
	if _, _, err := Head(strings.NewReader(`{"half`)); err == nil {
		t.Error("only a partial line: no records")
	}
	var broken *ErrBroken
	if _, _, err := Head(strings.NewReader(lines[1] + lines[0])); !errors.As(err, &broken) {
		t.Errorf("broken chain: %v", err)
	}
	a := Anchor{At: "2026-12-05T01:02:03Z", Head: head, Records: 3, Stream: "fs/20261205T010203Z-42.jsonl"}
	if got := string(a.Line()); got != `{"at":"2026-12-05T01:02:03Z","head":"`+head+`","records":3,"stream":"fs/20261205T010203Z-42.jsonl"}` {
		t.Errorf("line %s", got)
	}
}

// Verifies: FR-026 (a record longer than 16 MiB is refused as broken, not read whole)
func TestHugeRecord(t *testing.T) {
	var broken *ErrBroken
	if _, err := Verify(io.MultiReader(strings.NewReader(`{"x":"`), io.LimitReader(zeros{}, 17<<20))); !errors.As(err, &broken) {
		t.Errorf("err %v", err)
	}
}

type zeros struct{}

func (zeros) Read(p []byte) (int, error) {
	for i := range p {
		p[i] = '0'
	}
	return len(p), nil
}
