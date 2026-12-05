package aggregate

import (
	"bufio"
	"context"
	"encoding/json"
	"io"
	"strings"
	"testing"
	"time"

	"github.com/1337-llama/robust-mcp-bulwark/internal/jsonrpc"
)

// listenServer acks each listen with ack(filter) and sends whatever the test
// puts on emit (with {{sub}} replaced by its upstream listen id).
type listenServer struct {
	id        string
	caps      string
	resources []string
	ack       func(f map[string]any) map[string]any
	emit      chan string
	listens   chan map[string]any // {"id": upstream id, "filter": ...}
	cancels   chan string
}

func newListenServer(id, caps string, resources []string, ack func(map[string]any) map[string]any) *listenServer {
	return &listenServer{id: id, caps: caps, resources: resources, ack: ack, emit: make(chan string, 16), listens: make(chan map[string]any, 16), cancels: make(chan string, 16)}
}

func (s *listenServer) upstream() Upstream {
	return Upstream{ID: s.id, Run: func(ctx context.Context, stdin io.Reader, stdout io.Writer) (int, error) {
		lines := make(chan []byte)
		go func() {
			br := bufio.NewReader(stdin)
			for {
				l, err := jsonrpc.ReadLine(br, 1<<20)
				if err != nil {
					close(lines)
					return
				}
				lines <- l
			}
		}()
		sub := ""
		for {
			select {
			case l, ok := <-lines:
				if !ok {
					return 0, nil
				}
				m, err := jsonrpc.Parse(l, 64)
				if err != nil {
					continue
				}
				switch m.Method {
				case "server/discover":
					stdout.Write([]byte(`{"jsonrpc":"2.0","id":` + string(jsonrpc.Serialize(m.ID)) + `,"result":{"resultType":"complete","supportedVersions":["2026-07-28"],"capabilities":` + s.caps + `,"ttlMs":0,"cacheScope":"public"}}` + "\n"))
				case "resources/list", "resources/templates/list", "tools/list":
					var items []string
					if m.Method == "resources/list" {
						for _, u := range s.resources {
							items = append(items, `{"uri":"`+u+`","name":"n"}`)
						}
					}
					key := listKeys[m.Method]
					stdout.Write([]byte(`{"jsonrpc":"2.0","id":` + string(jsonrpc.Serialize(m.ID)) + `,"result":{"resultType":"complete","` + key + `":[` + strings.Join(items, ",") + `],"ttlMs":0,"cacheScope":"public"}}` + "\n"))
				case "subscriptions/listen":
					sub = string(jsonrpc.Serialize(m.ID))
					var f map[string]any
					json.Unmarshal(jsonrpc.Serialize(m.Root.Get("params").Get("notifications")), &f)
					s.listens <- map[string]any{"id": sub, "filter": f}
					a, _ := json.Marshal(s.ack(f))
					stdout.Write([]byte(`{"jsonrpc":"2.0","method":"notifications/subscriptions/acknowledged","params":{"notifications":` + string(a) + `,"_meta":{"io.modelcontextprotocol/subscriptionId":` + sub + `}}}` + "\n"))
				case "notifications/cancelled":
					s.cancels <- string(jsonrpc.Serialize(m.Root.Get("params").Get("requestId")))
				}
			case e := <-s.emit:
				stdout.Write([]byte(strings.ReplaceAll(e, "{{sub}}", sub) + "\n"))
			}
		}
	}}
}

func echoAck(f map[string]any) map[string]any { return f }

func note(method, extra string) string {
	if extra != "" {
		extra += ","
	}
	return `{"jsonrpc":"2.0","method":"` + method + `","params":{` + extra + `"_meta":{"io.modelcontextprotocol/subscriptionId":{{sub}}}}}`
}

func listenReq(id, filter string) string {
	return `{"jsonrpc":"2.0","id":` + id + `,"method":"subscriptions/listen","params":{"notifications":` + filter + `,` + meta + `}}`
}

func recv[T any](t *testing.T, ch chan T) T {
	t.Helper()
	select {
	case v := <-ch:
		return v
	case <-time.After(5 * time.Second):
		t.Fatal("timed out")
	}
	var zero T
	return zero
}

func compact(v any) string {
	b, _ := json.Marshal(v)
	return string(b)
}

// Verifies: FR-041, T-23 (spec 009 AC-15a-d: split per server, acknowledgment merge, forwarding rules, invalidation)
func TestListen(t *testing.T) {
	a := newListenServer("a", `{"tools":{"listChanged":true},"resources":{"subscribe":true,"listChanged":true}}`, []string{"file:///a"}, echoAck)
	b := newListenServer("b", `{"prompts":{"listChanged":true},"resources":{"subscribe":true}}`, []string{"file:///b"}, func(f map[string]any) map[string]any {
		return map[string]any{"promptsListChanged": true} // b doesn't honor its URI
	})
	c := open(t, Options{Upstreams: []Upstream{a.upstream(), b.upstream()}})
	defer c.close()
	listed(t, c.call(req("0", "resources/list", "")), "resources")
	c.send(listenReq(`"L"`, `{"toolsListChanged":true,"promptsListChanged":true,"resourcesListChanged":true,"resourceSubscriptions":["file:///a","file:///b","file:///nobody"]}`))
	// a: Split. Each server gets only its own types and URIs.
	la, lb := recv(t, a.listens), recv(t, b.listens)
	if got := compact(la["filter"]); got != `{"resourceSubscriptions":["file:///a"],"resourcesListChanged":true,"toolsListChanged":true}` {
		t.Errorf("a's filter %s", got)
	}
	if got := compact(lb["filter"]); got != `{"promptsListChanged":true,"resourceSubscriptions":["file:///b"]}` {
		t.Errorf("b's filter %s", got)
	}
	// b: one acknowledgment, per type and per URI owner, with the client's id.
	ack := c.next()
	if ack["method"] != "notifications/subscriptions/acknowledged" {
		t.Fatalf("first message %v", ack)
	}
	p := ack["params"].(map[string]any)
	if got := compact(p["notifications"]); got != `{"promptsListChanged":true,"resourceSubscriptions":["file:///a"],"resourcesListChanged":true,"toolsListChanged":true}` {
		t.Errorf("ack %s", got)
	}
	if p["_meta"].(map[string]any)["io.modelcontextprotocol/subscriptionId"] != "L" {
		t.Errorf("ack subscriptionId %v", p["_meta"])
	}
	// c: Forward. Only acknowledged types, only the acknowledged URIs and
	// their sub-resources, with the client's id. a's messages arrive in order.
	snaps := func() int {
		c.r.snapMu.Lock()
		defer c.r.snapMu.Unlock()
		return len(c.r.snaps)
	}
	b.emit <- note("notifications/resources/updated", `"uri":"file:///a"`)      // a's URI, from b
	a.emit <- note("notifications/prompts/list_changed", "")                    // a didn't acknowledge it
	a.emit <- note("notifications/resources/updated", `"uri":"file:///nobody"`) // not a URI a acknowledged
	a.emit <- note("notifications/resources/updated", `"uri":"file:///a/x"`)    // a sub-resource of a's
	for i, want := range []string{"notifications/resources/updated", "notifications/tools/list_changed"} {
		m := c.next()
		if m["method"] != want || m["params"].(map[string]any)["_meta"].(map[string]any)["io.modelcontextprotocol/subscriptionId"] != "L" {
			t.Errorf("forwarded %v, want %s with the client's id", m, want)
		}
		if i == 0 {
			if n := snaps(); n == 0 { // an unacknowledged list_changed invalidates nothing
				t.Errorf("snapshots dropped by an unacknowledged list_changed")
			}
			a.emit <- note("notifications/tools/list_changed", "")
		}
	}
	// d: Invalidate. The listing taken before the list_changed is gone.
	time.Sleep(50 * time.Millisecond)
	c.rec.mu.Lock()
	var reasons []string
	for _, r := range c.rec.recs {
		reasons = append(reasons, r.Reason)
	}
	c.rec.mu.Unlock()
	for _, want := range []string{"aggregate:unknown_uri", "aggregate:foreign_update"} {
		if !strings.Contains(strings.Join(reasons, ","), want) {
			t.Errorf("no %s record in %v", want, reasons)
		}
	}
	r := c.r
	r.snapMu.Lock()
	n, idx := len(r.snaps), r.resIndex
	r.snapMu.Unlock()
	if n != 0 || idx != nil {
		t.Errorf("after list_changed: %d snapshots, index %v", n, idx)
	}
}

// Verifies: FR-041 (spec 009 AC-15e: a cancel goes to every part; the client's listen ends when every part has)
func TestListenCancelClose(t *testing.T) {
	a := newListenServer("a", `{"tools":{"listChanged":true}}`, nil, echoAck)
	b := newListenServer("b", `{"tools":{"listChanged":true}}`, nil, echoAck)
	c := open(t, Options{Upstreams: []Upstream{a.upstream(), b.upstream()}})
	defer c.close()
	c.send(listenReq("1", `{"toolsListChanged":true}`))
	ua, ub := recv(t, a.listens)["id"].(string), recv(t, b.listens)["id"].(string)
	c.next() // the acknowledgment
	c.send(`{"jsonrpc":"2.0","method":"notifications/cancelled","params":{"requestId":1}}`)
	if got := recv(t, a.cancels); got != ua {
		t.Errorf("a cancel %s, want %s", got, ua)
	}
	if got := recv(t, b.cancels); got != ub {
		t.Errorf("b cancel %s, want %s", got, ub)
	}
	// A second listen: a ends its part with a result, b with its own cancel; then the client's listen ends.
	c.send(listenReq("2", `{"toolsListChanged":true}`))
	recv(t, a.listens)
	recv(t, b.listens)
	c.next()
	a.emit <- `{"jsonrpc":"2.0","id":{{sub}},"result":{"resultType":"complete","_meta":{"io.modelcontextprotocol/subscriptionId":{{sub}}}}}`
	b.emit <- `{"jsonrpc":"2.0","method":"notifications/cancelled","params":{"requestId":{{sub}},"reason":"shutdown"}}`
	m := c.next()
	if m["id"] != float64(2) || m["result"].(map[string]any)["_meta"].(map[string]any)["io.modelcontextprotocol/subscriptionId"] != float64(2) {
		t.Errorf("close: %v", m)
	}
}

// Verifies: FR-040 (spec 012 AC-12, decision 62: an HTTP part whose stream closed after
// its acknowledgment ends the whole client listen: the stdio part next to it is
// cancelled, and the client gets the listen result)
func TestListenHTTPPartDropped(t *testing.T) {
	a := newListenServer("a", `{"tools":{"listChanged":true}}`, nil, echoAck)
	h := newListenServer("h", `{"tools":{"listChanged":true}}`, nil, echoAck)
	hu := h.upstream()
	hu.HTTP = true
	c := open(t, Options{Upstreams: []Upstream{a.upstream(), hu}})
	defer c.close()
	c.send(listenReq("3", `{"toolsListChanged":true}`))
	ua := recv(t, a.listens)["id"].(string)
	recv(t, h.listens)
	c.next() // the acknowledgment
	h.emit <- `{"jsonrpc":"2.0","id":{{sub}},"error":{"code":-32603,"message":"upstream HTTP listen stream closed"}}`
	if got := recv(t, a.cancels); got != ua {
		t.Errorf("a cancel %s, want %s", got, ua)
	}
	m := c.next()
	if m["id"] != float64(3) || m["result"].(map[string]any)["_meta"].(map[string]any)["io.modelcontextprotocol/subscriptionId"] != float64(3) {
		t.Errorf("client got %v", m)
	}
}

// Verifies: FR-040 (spec 012 AC-12: an HTTP part that fails before its acknowledgment
// only ends that part; the client still gets the stdio part's acknowledgment)
func TestListenHTTPPartFailsEarly(t *testing.T) {
	a := newListenServer("a", `{"tools":{"listChanged":true}}`, nil, echoAck)
	h := fakeServer("h", func(method string, _ *jsonrpc.Value) string { // answers the listen with an error, no acknowledgment
		if method == "server/discover" {
			return `{"resultType":"complete","supportedVersions":["2026-07-28"],"capabilities":{"tools":{"listChanged":true}},"ttlMs":0,"cacheScope":"public"}`
		}
		return ""
	})
	h.HTTP = true
	c := open(t, Options{Upstreams: []Upstream{a.upstream(), h}})
	defer c.close()
	c.send(listenReq("4", `{"toolsListChanged":true}`))
	recv(t, a.listens)
	m := c.next()
	if m["method"] != "notifications/subscriptions/acknowledged" {
		t.Fatalf("client got %v, want the acknowledgment", m)
	}
	select {
	case got := <-a.cancels:
		t.Errorf("the stdio part was cancelled (%s)", got)
	case <-time.After(200 * time.Millisecond):
	}
}
