package aggregate

import (
	"bufio"
	"context"
	"io"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/1337-llama/robust-mcp-bulwark/internal/jsonrpc"
)

// crasher answers discover and listen, answers tools/call "ok", and exits
// (like a crashed server) on tools/call "crash". Each Run is one generation.
type crasher struct {
	mu      sync.Mutex
	id      string
	runs    int
	listens chan string
	mute    map[int]bool // generations that never answer discover
}

func (s *crasher) upstream() Upstream {
	return Upstream{ID: s.id, Run: func(ctx context.Context, stdin io.Reader, stdout io.Writer) (int, error) {
		s.mu.Lock()
		s.runs++
		mute := s.mute[s.runs]
		s.mu.Unlock()
		br := bufio.NewReader(stdin)
		for {
			line, err := jsonrpc.ReadLine(br, 1<<20)
			if err != nil {
				return 0, nil
			}
			m, err := jsonrpc.Parse(line, 64)
			if err != nil || m.ID == nil {
				continue
			}
			id := string(jsonrpc.Serialize(m.ID))
			switch m.Method {
			case "server/discover":
				if mute {
					continue
				}
				stdout.Write([]byte(`{"jsonrpc":"2.0","id":` + id + `,"result":{"resultType":"complete","supportedVersions":["2026-07-28"],"capabilities":{"tools":{"listChanged":true}},"ttlMs":0,"cacheScope":"public"}}` + "\n"))
			case "subscriptions/listen":
				if s.listens != nil {
					s.listens <- id
				}
				stdout.Write([]byte(`{"jsonrpc":"2.0","method":"notifications/subscriptions/acknowledged","params":{"notifications":{"toolsListChanged":true},"_meta":{"io.modelcontextprotocol/subscriptionId":` + id + `}}}` + "\n"))
			case "tools/call":
				if m.Root.Get("params").Get("name").Str == "crash" {
					return 1, nil
				}
				stdout.Write([]byte(`{"jsonrpc":"2.0","id":` + id + `,"result":{"resultType":"complete","content":[{"type":"text","text":"` + s.id + `"}]}}` + "\n"))
			}
		}
	}}
}

func (s *crasher) generations() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.runs
}

type fakeClock struct {
	mu    sync.Mutex
	waits []time.Duration
}

func (f *fakeClock) after(d time.Duration) <-chan time.Time {
	f.mu.Lock()
	f.waits = append(f.waits, d)
	f.mu.Unlock()
	ch := make(chan time.Time, 1)
	ch <- time.Time{}
	return ch
}

func errMsg(m map[string]any) string {
	if e, _ := m["error"].(map[string]any); e != nil {
		return e["message"].(string)
	}
	return ""
}

func waitFor(t *testing.T, what string, ok func() bool) {
	t.Helper()
	for deadline := time.Now().Add(5 * time.Second); !ok(); time.Sleep(10 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for %s", what)
		}
	}
}

// Verifies: FR-041 (spec 009 AC-16: a pending call gets -32603, restarts back off 1, 2, 4 s up to restart_limit, the others keep working)
func TestRestart(t *testing.T) {
	a, b := &crasher{id: "a"}, &crasher{id: "b"}
	clock := &fakeClock{}
	c := open(t, Options{Upstreams: []Upstream{a.upstream(), b.upstream()}, RestartLimit: 3, After: clock.after})
	defer c.close()
	for i := 1; i <= 4; i++ { // the first run and three restarts
		waitFor(t, "a up", func() bool { return a.generations() == i && c.r.byID("a").isAlive() })
		if m := c.call(req("1", "tools/call", `"name":"a__crash","arguments":{}`)); errMsg(m) != "server a unavailable" {
			t.Fatalf("generation %d: pending call got %v", i, m)
		}
		if m := c.call(req("2", "tools/call", `"name":"b__ok","arguments":{}`)); m["result"] == nil {
			t.Fatalf("b stopped working: %v", m)
		}
	}
	waitFor(t, "a down for good", func() bool { return !c.r.byID("a").isAlive() })
	time.Sleep(50 * time.Millisecond)
	if n := a.generations(); n != 4 {
		t.Errorf("%d generations, want 4 (restart_limit 3)", n)
	}
	if m := c.call(req("3", "tools/call", `"name":"a__ok","arguments":{}`)); errMsg(m) != "server a unavailable" {
		t.Errorf("after the limit: %v", m)
	}
	clock.mu.Lock()
	if got := fmtDur(clock.waits); got != "1s 2s 4s" {
		t.Errorf("backoff %s", got)
	}
	clock.mu.Unlock()
	var downs, ups int
	c.rec.mu.Lock()
	for _, r := range c.rec.recs {
		switch r.Event {
		case "server_down":
			downs++
		case "server_up":
			ups++
		}
	}
	c.rec.mu.Unlock()
	if downs != 4 || ups != 3 {
		t.Errorf("%d server_down, %d server_up records", downs, ups)
	}
}

// Verifies: FR-041 (spec 009 AC-16: a restarted server that fails discover is stopped and restarted again)
func TestRestartFailsDiscover(t *testing.T) {
	a := &crasher{id: "a", mute: map[int]bool{2: true}}
	c := open(t, Options{Upstreams: []Upstream{a.upstream()}, RestartLimit: 3, After: (&fakeClock{}).after, Timeout: 100 * time.Millisecond})
	defer c.close()
	waitFor(t, "a up", func() bool { return c.r.byID("a").isAlive() })
	c.call(req("1", "tools/call", `"name":"a__crash","arguments":{}`))
	waitFor(t, "a back up", func() bool { return a.generations() == 3 && c.r.byID("a").isAlive() })
	if m := c.call(req("2", "tools/call", `"name":"a__ok","arguments":{}`)); m["result"] == nil {
		t.Errorf("after the retried restart: %v", m)
	}
}

func fmtDur(d []time.Duration) string {
	var s []string
	for _, x := range d {
		s = append(s, x.String())
	}
	return strings.Join(s, " ")
}

// Verifies: FR-041 (spec 009 AC-15f, AC-16: a listen is re-opened on restart, and the client hears list_changed on down and up)
func TestRestartListen(t *testing.T) {
	a := &crasher{id: "a", listens: make(chan string, 8)}
	clock := &fakeClock{}
	c := open(t, Options{Upstreams: []Upstream{a.upstream()}, RestartLimit: 1, After: clock.after})
	defer c.close()
	waitFor(t, "a up", func() bool { return c.r.byID("a").isAlive() })
	c.send(listenReq(`"L"`, `{"toolsListChanged":true}`))
	recv(t, a.listens)
	if m := c.next(); m["method"] != "notifications/subscriptions/acknowledged" {
		t.Fatalf("ack: %v", m)
	}
	c.send(req("1", "tools/call", `"name":"a__crash","arguments":{}`))
	var changed int
	for changed < 2 { // one when a goes down, one when it is back
		m := c.next()
		if m["method"] == "notifications/tools/list_changed" {
			if m["params"].(map[string]any)["_meta"].(map[string]any)["io.modelcontextprotocol/subscriptionId"] != "L" {
				t.Errorf("list_changed without the client's id: %v", m)
			}
			changed++
		}
	}
	recv(t, a.listens) // the part was re-opened on the new generation
}
