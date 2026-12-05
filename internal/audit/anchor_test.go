package audit

import (
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"testing/iotest"
	"time"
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

const goodHead = "sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"

// Verifies: FR-047 (spec 013 AC-4: strict anchor lines; blank lines allowed;
// an error names the line)
func TestParseAnchors(t *testing.T) {
	good := `{"at":"2026-12-05T01:02:03Z","head":"` + goodHead + `","records":3,"stream":"fs/20261205T010203Z-42.jsonl"}`
	as, err := ParseAnchors(strings.NewReader("\n" + good + "\r\n  \n" + strings.Replace(good, "fs/2026", "a.b_c-1/2026", 1) + "\n" + strings.Replace(good, "fs/20261205T010203Z-42", "fs/cli", 1)))
	if err != nil || len(as) != 3 || as[0].Records != 3 || as[1].Stream != "a.b_c-1/20261205T010203Z-42.jsonl" || as[2].Stream != "fs/cli.jsonl" || as[0].Head != goodHead {
		t.Fatalf("%+v %v", as, err)
	}
	bad := map[string]string{
		"not JSON":        `{"at":`,
		"not an object":   `[1]`,
		"missing field":   `{"at":"2026-12-05T01:02:03Z","head":"` + goodHead + `","records":3}`,
		"extra field":     strings.Replace(good, `{"at"`, `{"x":1,"at"`, 1),
		"duplicate field": strings.Replace(good, `{"at"`, `{"records":3,"at"`, 1),
		"at not a time":   strings.Replace(good, "2026-12-05T01:02:03Z", "yesterday", 1),
		"at a number":     strings.Replace(good, `"2026-12-05T01:02:03Z"`, `1`, 1),
		"records 0":       strings.Replace(good, `:3,`, `:0,`, 1),
		"records -1":      strings.Replace(good, `:3,`, `:-1,`, 1),
		"records 3.0":     strings.Replace(good, `:3,`, `:3.0,`, 1),
		"records 3e0":     strings.Replace(good, `:3,`, `:3e0,`, 1),
		"records huge":    strings.Replace(good, `:3,`, `:99999999999999999999,`, 1),
		"records string":  strings.Replace(good, `:3,`, `:"3",`, 1),
		"head upper":      strings.Replace(good, "abcdef\",", "ABCDEF\",", 1),
		"head short":      strings.Replace(good, "abcdef\",", "abcde\",", 1),
		"head no prefix":  strings.Replace(good, "sha256:", "", 1),
		"stream no slash": strings.Replace(good, "fs/", "fs", 1),
		"stream deeper":   strings.Replace(good, "fs/", "fs/x/", 1),
		"stream dotdot":   strings.Replace(good, "fs/", "../", 1),
		"stream dot":      strings.Replace(good, "fs/", "./", 1),
		"stream observed": strings.Replace(good, "fs/", "x.observed/", 1),
		"stream bad id":   strings.Replace(good, "fs/", "f s/", 1),
		"stream bslash":   strings.Replace(good, "fs/", `fs\\x/`, 1),
		"file not ours":   strings.Replace(good, "20261205T010203Z-42.jsonl", "notes.jsonl", 1),
		"file ADS":        strings.Replace(good, ".jsonl", ".jsonl:x", 1),
		"file device":     strings.Replace(good, "20261205T010203Z-42.jsonl", "NUL", 1),
		"file dotdot":     strings.Replace(good, "20261205T010203Z-42.jsonl", "..", 1),
		"file pid empty":  strings.Replace(good, "Z-42", "Z-", 1),
		"file unicode":    strings.Replace(good, "Z-42", "Z-４２", 1),
	}
	for name, line := range bad {
		_, err := ParseAnchors(strings.NewReader(good + "\n\n" + line + "\n"))
		if err == nil || !strings.HasPrefix(err.Error(), "line 3: ") {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func FuzzParseAnchors(f *testing.F) {
	f.Add(`{"at":"2026-12-05T01:02:03Z","head":"` + goodHead + `","records":3,"stream":"fs/cli.jsonl"}`)
	f.Add(`{"at":"x","head":"","records":0,"stream":"../x"}` + "\n\n")
	f.Fuzz(func(t *testing.T, s string) {
		as, err := ParseAnchors(strings.NewReader(s))
		if err != nil {
			return
		}
		for _, a := range as { // whatever is accepted is a valid anchor and round-trips
			again, err := ParseAnchors(strings.NewReader(string(a.Line())))
			if err != nil || len(again) != 1 || again[0] != a {
				t.Fatalf("%+v: %+v %v", a, again, err)
			}
		}
	})
}

// Verifies: FR-047 (spec 013 AC-5: ok, truncated, mismatch; a chain broken
// before the anchor counts as truncated)
func TestCheck(t *testing.T) {
	path, _ := writeChain(t, 5)
	b, _ := os.ReadFile(path)
	lines := strings.SplitAfter(strings.TrimSuffix(string(b), "\n"), "\n")
	_, head3, _ := Head(strings.NewReader(strings.Join(lines[:3], "")))
	a := Anchor{Head: head3, Records: 3}
	check := func(s string) (int, bool) {
		n, ok, err := Check(strings.NewReader(s), a)
		if err != nil {
			t.Fatal(err)
		}
		return n, ok
	}
	if n, ok := check(string(b)); n != 3 || !ok {
		t.Errorf("ok: %d %v", n, ok)
	}
	if n, ok := check(strings.Join(lines[:2], "") + strings.TrimSuffix(lines[2], "\n")); n != 2 || ok {
		t.Errorf("truncated (last anchored record cut mid-line): %d %v", n, ok)
	}
	if n, ok := check(lines[0] + lines[2]); n != 1 || ok {
		t.Errorf("record 2 deleted: %d %v", n, ok)
	}
	dir := t.TempDir() // another valid chain, as long, with other records
	w, err := Open(filepath.Join(dir, "audit", "fs"), filepath.Join(dir, "audit.key"), time.Now)
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 5; i++ {
		w.Write(Record{Event: "call_decision", Method: "tools/list"})
	}
	w.Close()
	other, _ := filepath.Glob(filepath.Join(dir, "audit", "fs", "*.jsonl"))
	ob, _ := os.ReadFile(other[0])
	if n, ok := check(string(ob)); n != 3 || ok {
		t.Errorf("rewritten: %d %v", n, ok)
	}
	if _, _, err := Check(iotest.ErrReader(errors.New("disk")), a); err == nil {
		t.Error("a read error is an error")
	}
}
