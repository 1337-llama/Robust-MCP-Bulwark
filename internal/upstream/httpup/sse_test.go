package httpup

import (
	"bufio"
	"errors"
	"io"
	"strings"
	"testing"
	"time"
)

func events(t *testing.T, in string, max int) ([]string, int, error) {
	t.Helper()
	r := &sseReader{r: bufio.NewReader(strings.NewReader(in)), max: max}
	var got []string
	active := 0
	for {
		data, err := r.next(func() { active++ })
		if err != nil {
			return got, active, err
		}
		got = append(got, string(data))
	}
}

// Verifies: FR-040 (spec 012 AC-8: CR, LF and CRLF endings, comments, multi-line data, ignored fields; AC-9: line and event limits)
func TestSSE(t *testing.T) {
	in := "\ufeff: keep-alive\r\nevent: message\r\nid: 7\r\nretry: 10\r\ndata: {\"a\":\r\ndata:1}\r\n\r\n" +
		"data:x\rcolour: red\r\r" + // CR endings, an unknown field
		"data\n\n" + // a field with no colon is an empty value
		":\n\n" + // a comment alone dispatches nothing
		"data: dropped at EOF, never ended by a blank line"
	got, active, err := events(t, in, 1<<10)
	if err != io.EOF {
		t.Fatalf("err %v", err)
	}
	want := []string{"{\"a\":\n1}", "x", ""}
	if strings.Join(got, "|") != strings.Join(want, "|") {
		t.Errorf("events %q, want %q", got, want)
	}
	if active != 5 { // two comments and three events
		t.Errorf("activity %d, want 5", active)
	}
	if _, _, err := events(t, "data: "+strings.Repeat("x", 100)+"\n\n", 64); !errors.Is(err, errLimit) {
		t.Errorf("long line: %v", err)
	}
	if _, _, err := events(t, strings.Repeat("data: "+strings.Repeat("x", 40)+"\n", 3)+"\n", 64); !errors.Is(err, errLimit) {
		t.Errorf("long event: %v", err)
	}
	r := &sseReader{r: bufio.NewReader(strings.NewReader(strings.Repeat(":\n", 50))), max: 64, maxTotal: 64} // comments alone count toward the whole response
	if _, err := r.next(func() {}); !errors.Is(err, errTotal) {
		t.Errorf("comments past the whole-response limit: %v", err)
	}
	// An event ended by a lone CR is delivered at once, without waiting for the next byte (a live stream may send none).
	pr, pw := io.Pipe()
	ch := make(chan string, 1)
	go func() {
		d, _ := (&sseReader{r: bufio.NewReader(pr), max: 64}).next(func() {})
		ch <- string(d)
	}()
	pw.Write([]byte("data: x\r\r"))
	select {
	case d := <-ch:
		if d != "x" {
			t.Errorf("CR-ended event %q", d)
		}
	case <-time.After(2 * time.Second):
		t.Error("a CR-ended event waited for another byte")
	}
	pw.Close()
	if _, _, err := events(t, ": "+strings.Repeat("x", 100)+"\n", 64); !errors.Is(err, errLimit) {
		t.Errorf("long comment: %v", err)
	}
}
