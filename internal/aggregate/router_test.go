package aggregate

import (
	"bufio"
	"context"
	"errors"
	"io"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/1337-llama/robust-mcp-bulwark/internal/audit"
)

type recorder struct {
	mu   sync.Mutex
	recs []audit.Record
}

func (r *recorder) Write(rec audit.Record) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.recs = append(r.recs, rec)
	return nil
}

func (r *recorder) events() []string {
	r.mu.Lock()
	defer r.mu.Unlock()
	var e []string
	for _, x := range r.recs {
		e = append(e, x.Event)
	}
	return e
}

// echoUpstream stands in for one server's proxy.Run: it reads until the
// router closes its stdin, like a proxy whose client went away.
func echoUpstream(started chan<- string, id string, err error) Upstream {
	return Upstream{ID: id, Run: func(ctx context.Context, stdin io.Reader, stdout io.Writer) (int, error) {
		started <- id
		io.Copy(io.Discard, stdin)
		return 0, err
	}}
}

func run(t *testing.T, ups []Upstream, client string) (out string, code int, rec *recorder, err error) {
	t.Helper()
	rec = &recorder{}
	var b strings.Builder
	done := make(chan struct{})
	go func() {
		code, err = Run(context.Background(), Options{Upstreams: ups, Audit: rec, ConfigDigest: "sha256:x", Version: "test", Timeout: 100 * time.Millisecond}, strings.NewReader(client), &b)
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("serve did not stop after stdin closed")
	}
	return b.String(), code, rec, err
}

// Verifies: FR-041 (spec 009 AC-3, AC-13 default refusal, AC-17)
func TestSkeleton(t *testing.T) {
	started := make(chan string, 2)
	out, code, rec, err := run(t, []Upstream{echoUpstream(started, "a", nil), echoUpstream(started, "b", nil)},
		`{"jsonrpc":"2.0","id":1,"method":"no/such","params":{`+meta+`}}`+"\n"+`{"jsonrpc":"2.0","method":"notifications/initialized"}`+"\n")
	if code != 0 || err != nil {
		t.Fatalf("exit %d %v", code, err)
	}
	if len(started) != 2 {
		t.Errorf("started %d upstreams", len(started))
	}
	sc := bufio.NewScanner(strings.NewReader(out))
	var lines []string
	for sc.Scan() {
		lines = append(lines, sc.Text())
	}
	if len(lines) != 1 || !strings.Contains(lines[0], `"id":1`) || !strings.Contains(lines[0], `-32601`) {
		t.Errorf("client got %q", lines)
	}
	ev := rec.events()
	if len(ev) < 4 || ev[0] != "start" || ev[len(ev)-1] != "stop" || !strings.Contains(strings.Join(ev, ","), "route_refused") {
		t.Errorf("_gateway events %v", ev)
	}
	if d := rec.recs[0].Detail; d["config_digest"] != "sha256:x" || strings.Join(d["server_ids"].([]string), ",") != "a,b" {
		t.Errorf("start record %+v", d)
	}
	for _, r := range rec.recs {
		if r.ServerID != "_gateway" {
			t.Errorf("record for %q in the _gateway stream", r.ServerID)
		}
	}
}

// Verifies: FR-041 (spec 009 AC-17: 70 if Bulwark itself failed)
func TestSkeletonInternalError(t *testing.T) {
	started := make(chan string, 2)
	_, code, _, err := run(t, []Upstream{echoUpstream(started, "a", nil), echoUpstream(started, "b", errors.New("boom"))}, "")
	if code != 70 || err == nil {
		t.Errorf("exit %d %v, want 70 and an error", code, err)
	}
}
