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

// scripted is a server that answers discover, and for tools/call runs its
// script: it may send notifications first, then answers unless hold is set
// (a held call is answered only when it is cancelled, which it records).
type scripted struct {
	mu        sync.Mutex
	id        string
	before    func(token string) []string // notifications to send before the result
	hold      bool
	cancelled []string
	got       chan string // every line it receives
}

func (s *scripted) upstream() Upstream {
	return Upstream{ID: s.id, Run: func(ctx context.Context, stdin io.Reader, stdout io.Writer) (int, error) {
		br := bufio.NewReader(stdin)
		held := map[string]bool{}
		for {
			line, err := jsonrpc.ReadLine(br, 1<<20)
			if err != nil {
				return 0, nil
			}
			m, err := jsonrpc.Parse(line, 64)
			if err != nil {
				continue
			}
			if s.got != nil {
				s.got <- string(line)
			}
			id := ""
			if m.ID != nil {
				id = string(jsonrpc.Serialize(m.ID))
			}
			switch {
			case m.Method == "server/discover":
				stdout.Write([]byte(`{"jsonrpc":"2.0","id":` + id + `,"result":` + okDiscover + "}\n"))
			case m.Method == "notifications/cancelled":
				rid := string(jsonrpc.Serialize(m.Root.Get("params").Get("requestId")))
				s.mu.Lock()
				s.cancelled = append(s.cancelled, rid)
				s.mu.Unlock()
				if held[rid] { // a late response: the router must drop it
					stdout.Write([]byte(`{"jsonrpc":"2.0","id":` + rid + `,"result":{"resultType":"complete","content":[],"late":true}}` + "\n"))
				}
			case m.Method == "tools/call":
				token := ""
				if t := m.Root.Get("params").Get("_meta").Get("progressToken"); t != nil {
					token = string(jsonrpc.Serialize(t))
				}
				if s.before != nil {
					for _, n := range s.before(token) {
						stdout.Write([]byte(n + "\n"))
					}
				}
				if s.hold {
					held[id] = true
					continue
				}
				stdout.Write([]byte(`{"jsonrpc":"2.0","id":` + id + `,"result":{"resultType":"complete","content":[{"type":"text","text":"` + s.id + `"}]}}` + "\n"))
			}
		}
	}}
}

func progress(token, msg string) string {
	return `{"jsonrpc":"2.0","method":"notifications/progress","params":{"progressToken":` + token + `,"progress":1,"message":"` + msg + `"}}`
}

// Verifies: FR-041 (spec 009 AC-14: progress only from the server holding the token's request; log messages only during a request)
func TestProgressScoping(t *testing.T) {
	a := &scripted{id: "a", before: func(tok string) []string {
		return []string{progress(tok, "a-own"), progress(`"tok-b"`, "a-forged"),
			`{"jsonrpc":"2.0","method":"notifications/message","params":{"level":"info","data":"a-log"}}`}
	}}
	b := &scripted{id: "b"}
	c := open(t, Options{Upstreams: []Upstream{a.upstream(), b.upstream()}})
	// No request of a's owns "tok-b", so a's progress for it must be dropped.
	c.send(`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"a__x","arguments":{},"_meta":{"progressToken":"tok-a","io.modelcontextprotocol/protocolVersion":"2026-07-28","io.modelcontextprotocol/clientCapabilities":{}}}}`)
	var got []string
	for len(got) < 3 {
		m := c.next()
		switch {
		case m["method"] == "notifications/progress":
			got = append(got, m["params"].(map[string]any)["message"].(string))
		case m["method"] == "notifications/message":
			got = append(got, "log")
		default:
			got = append(got, "result")
		}
	}
	if strings.Join(got, ",") != "a-own,log,result" {
		t.Errorf("client got %v", got)
	}
	c.close()
	found := false
	for _, r := range c.rec.recs {
		found = found || r.Reason == "aggregate:foreign_progress"
	}
	if !found {
		t.Errorf("no aggregate:foreign_progress record")
	}
}

// Verifies: FR-041 (spec 009 AC-14: a cancel reaches only the server holding the request, with its id; the late response is dropped)
func TestCancelRouting(t *testing.T) {
	a := &scripted{id: "a", hold: true, got: make(chan string, 16)}
	b := &scripted{id: "b", got: make(chan string, 16)}
	c := open(t, Options{Upstreams: []Upstream{a.upstream(), b.upstream()}})
	c.send(req(`"call-1"`, "tools/call", `"name":"a__slow","arguments":{}`))
	var upstreamID string
	deadline := time.After(5 * time.Second)
	for upstreamID == "" {
		select {
		case l := <-a.got:
			if m, _ := jsonrpc.Parse([]byte(l), 64); m.Method == "tools/call" {
				upstreamID = string(jsonrpc.Serialize(m.ID))
			}
		case <-deadline:
			t.Fatal("a never got the call")
		}
	}
	c.send(`{"jsonrpc":"2.0","method":"notifications/cancelled","params":{"requestId":"call-1","reason":"user"}}`,
		`{"jsonrpc":"2.0","method":"notifications/cancelled","params":{"requestId":"nobody"}}`)
	// The late response a sends must not reach the client; the next response is for id 2.
	if m := c.call(req("2", "tools/call", `"name":"b__fast","arguments":{}`)); m["id"] != float64(2) {
		t.Errorf("client got %v, want only the response to 2", m)
	}
	// Wait for a to see the cancel before closing: the router forwards it
	// concurrently with b's call, so closing first could cut it off.
	for seen := false; !seen; {
		select {
		case l := <-a.got:
			seen = strings.Contains(l, "notifications/cancelled")
		case <-deadline:
			t.Fatal("a never got the cancel")
		}
	}
	c.close()
	a.mu.Lock()
	defer a.mu.Unlock()
	if strings.Join(a.cancelled, ",") != upstreamID {
		t.Errorf("a got cancels %v, want %s", a.cancelled, upstreamID)
	}
	for len(b.got) > 0 {
		if l := <-b.got; strings.Contains(l, "cancelled") {
			t.Errorf("b got a cancel: %s", l)
		}
	}
}

// Verifies: FR-041 (spec 009 AC-14: one client id in flight at a time)
func TestDuplicateID(t *testing.T) {
	a := &scripted{id: "a", hold: true}
	c := open(t, Options{Upstreams: []Upstream{a.upstream()}})
	defer c.close()
	c.send(req("7", "tools/call", `"name":"a__slow","arguments":{}`))
	time.Sleep(50 * time.Millisecond)
	m := c.call(req("7", "tools/call", `"name":"a__slow","arguments":{}`))
	if e, _ := m["error"].(map[string]any); e == nil || e["code"] != float64(-32600) {
		t.Errorf("duplicate id: %v", m)
	}
}

// Verifies: FR-041 (spec 009 AC-14: one progressToken in flight at a time)
func TestDuplicateToken(t *testing.T) {
	a := &scripted{id: "a", hold: true}
	c := open(t, Options{Upstreams: []Upstream{a.upstream()}})
	defer c.close()
	call := func(id string) string {
		return `{"jsonrpc":"2.0","id":` + id + `,"method":"tools/call","params":{"name":"a__slow","arguments":{},"_meta":{"progressToken":"tok","io.modelcontextprotocol/protocolVersion":"2026-07-28","io.modelcontextprotocol/clientCapabilities":{}}}}`
	}
	c.send(call("1"))
	time.Sleep(50 * time.Millisecond)
	if e, _ := c.call(call("2"))["error"].(map[string]any); e == nil || e["code"] != float64(-32600) {
		t.Errorf("duplicate progressToken was not refused")
	}
}

// Verifies: FR-041 (spec 009 AC-14: a cancel that arrives while the request is still being routed is not lost)
func TestEarlyCancel(t *testing.T) {
	gate := make(chan struct{})
	a := &resourcer{resources: []string{"file:///a.txt"}}
	c := open(t, Options{Upstreams: []Upstream{fakeServer("a", func(method string, params *jsonrpc.Value) string {
		if method == "resources/list" {
			<-gate // the read waits for the index here
		}
		return a.handle(method, params)
	})}})
	c.send(req("1", "resources/read", `"uri":"file:///a.txt"`),
		`{"jsonrpc":"2.0","method":"notifications/cancelled","params":{"requestId":1}}`)
	time.Sleep(50 * time.Millisecond)
	close(gate)
	if m := c.call(req("2", "resources/read", `"uri":"file:///a.txt"`)); m["id"] != float64(2) {
		t.Errorf("client got %v, want only the response to 2", m)
	}
	c.close()
	if len(a.calls) != 1 {
		t.Errorf("a got %v, want only the second read", a.calls)
	}
}
