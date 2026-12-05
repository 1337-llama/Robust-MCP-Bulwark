package httpup

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"
)

// rig runs Run against handler, with the given client lines, and returns
// what Run wrote back and the records it made.
type rig struct {
	mu      sync.Mutex
	records []string
}

func (r *rig) run(t *testing.T, srvURL string, mutate func(*Config), lines ...string) string {
	t.Helper()
	u, _ := url.Parse(srvURL)
	c := Config{URL: u, Token: "tok-example", Connect: time.Second, Header: time.Second, Idle: time.Second, Request: 5 * time.Second,
		MaxMessage: 1 << 16, MaxDepth: 64, NotifyPerSecond: 100,
		Audit: func(e string, d map[string]any) { r.mu.Lock(); r.records = append(r.records, e); r.mu.Unlock() }}
	if mutate != nil {
		mutate(&c)
	}
	inR, inW := io.Pipe()
	var out strings.Builder
	var outMu sync.Mutex
	done := make(chan struct{})
	go func() {
		Run(context.Background(), c, inR, writerFunc(func(b []byte) { outMu.Lock(); out.Write(b); outMu.Unlock() }))
		close(done)
	}()
	for _, l := range lines {
		if d, ok := strings.CutPrefix(l, "sleep "); ok {
			ms, _ := time.ParseDuration(d)
			time.Sleep(ms)
			continue
		}
		io.WriteString(inW, l+"\n")
	}
	inW.Close()
	select {
	case <-done:
	case <-time.After(10 * time.Second):
		t.Fatal("Run did not return")
	}
	outMu.Lock()
	defer outMu.Unlock()
	return out.String()
}

func (r *rig) recs() string { r.mu.Lock(); defer r.mu.Unlock(); return strings.Join(r.records, " ") }

type writerFunc func([]byte)

func (f writerFunc) Write(b []byte) (int, error) { f(b); return len(b), nil }

const m26 = `"_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28"}`

// Verifies: FR-040 (spec 012 AC-3, AC-4, AC-6, AC-7, AC-14: one POST per request with headers from the body and the token; notifications never POSTed; the listing filtered and its annotations used)
func TestRunPosts(t *testing.T) {
	var mu sync.Mutex
	var got []*http.Request
	var bodies []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		b, _ := io.ReadAll(req.Body)
		mu.Lock()
		got, bodies = append(got, req), append(bodies, string(b))
		mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		if strings.Contains(string(b), `"tools/list"`) {
			io.WriteString(w, `{"jsonrpc":"2.0","id":1,"result":{"tools":[{"name":"q","inputSchema":{"type":"object","properties":{"region":{"type":"string","x-mcp-header":"Region"}}}},{"name":"bad","inputSchema":{"type":"object","properties":{"n":{"type":"number","x-mcp-header":"N"}}}}]}}`)
			return
		}
		io.WriteString(w, `{"jsonrpc":"2.0","id":2,"result":{"content":[]}}`)
	}))
	defer srv.Close()
	var r rig
	out := r.run(t, srv.URL, nil,
		`{"jsonrpc":"2.0","method":"notifications/initialized"}`,
		`{"jsonrpc":"2.0","id":1,"method":"tools/list","params":{`+m26+`}}`,
		"sleep 100ms",
		`{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"q","arguments":{"region":"us-west1"},`+m26+`}}`,
		"sleep 100ms",
		`{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"q","arguments":{"region":7},`+m26+`}}`)
	if len(got) != 2 {
		t.Fatalf("%d POSTs, want 2 (no notification, no refused call): %v", len(got), bodies)
	}
	if strings.Contains(out, `"bad"`) || !strings.Contains(out, `"name":"q"`) || !strings.Contains(r.recs(), "http.invalid_header_tool") {
		t.Errorf("listing not filtered: %s / %s", out, r.recs())
	}
	call := got[1]
	for k, v := range map[string]string{"Content-Type": "application/json", "Accept": "application/json, text/event-stream", "Accept-Encoding": "identity",
		"Mcp-Protocol-Version": "2026-07-28", "Mcp-Method": "tools/call", "Mcp-Name": "q", "Mcp-Param-Region": "us-west1", "Authorization": "Bearer tok-example"} {
		if call.Header.Get(k) != v {
			t.Errorf("%s = %q, want %q", k, call.Header.Get(k), v)
		}
	}
	if !strings.Contains(out, `"id":3,"error":{"code":-32602`) || !strings.Contains(r.recs(), "http.header_value") {
		t.Errorf("bad header value not refused: %s / %s", out, r.recs())
	}
}

// Verifies: FR-040 (spec 012 AC-7, AC-11, AC-12, AC-13: cancel closes the stream; each timeout; the listen stream; no redirect, no proxy)
func TestRunStreams(t *testing.T) {
	var cancelled = make(chan struct{}, 1)
	other := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		t.Errorf("the redirect target got a request (Authorization %q)", req.Header.Get("Authorization"))
	}))
	defer other.Close()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		b, _ := io.ReadAll(req.Body)
		name := req.Header.Get("Mcp-Name")
		fl := w.(http.Flusher)
		sse := func(s string) { w.Write([]byte(s)); fl.Flush() }
		switch {
		case name == "redirect":
			http.Redirect(w, req, other.URL, http.StatusFound)
		case name == "headers":
			time.Sleep(300 * time.Millisecond)
		case strings.Contains(string(b), "subscriptions/listen"):
			w.Header().Set("Content-Type", "text/event-stream")
			sse("data: {\"jsonrpc\":\"2.0\",\"method\":\"notifications/subscriptions/acknowledged\",\"params\":{}}\n\n")
			time.Sleep(300 * time.Millisecond) // quieter than the idle timeout: the listen stream has none
		default:
			w.Header().Set("Content-Type", "text/event-stream")
			sse(": open\n\n")
			switch name {
			case "cancel":
				<-req.Context().Done()
				cancelled <- struct{}{}
				return
			case "idle":
				time.Sleep(300 * time.Millisecond)
			case "total", "comments":
				for i := 0; i < 10; i++ {
					time.Sleep(40 * time.Millisecond)
					sse(": tick\n")
				}
			}
			id := map[string]string{"idle": "4", "total": "5", "comments": "6"}[name]
			sse(fmt.Sprintf("data: {\"jsonrpc\":\"2.0\",\"id\":%s,\"result\":{}}\n\n", id))
		}
	}))
	defer srv.Close()
	t.Setenv("HTTP_PROXY", "http://192.0.2.1:9") // ignored (AC-13)
	t.Setenv("HTTPS_PROXY", "http://192.0.2.1:9")
	call := func(id int, name string) string {
		return fmt.Sprintf(`{"jsonrpc":"2.0","id":%d,"method":"tools/call","params":{"name":%q,"arguments":{},%s}}`, id, name, m26)
	}
	var r rig
	out := r.run(t, srv.URL, func(c *Config) { c.Header, c.Idle = 200*time.Millisecond, 150*time.Millisecond },
		call(1, "redirect"), call(2, "cancel"), call(3, "headers"), call(4, "idle"), call(6, "comments"),
		`{"jsonrpc":"2.0","id":7,"method":"subscriptions/listen","params":{"notifications":{"toolsListChanged":true},`+m26+`}}`,
		"sleep 50ms", `{"jsonrpc":"2.0","method":"notifications/cancelled","params":{"requestId":2}}`,
		"sleep 400ms") // the listen stream closes on its own before stdin does
	var r2 rig
	out2 := r2.run(t, srv.URL, func(c *Config) { c.Request = 250 * time.Millisecond }, call(5, "total"))
	select {
	case <-cancelled:
	case <-time.After(2 * time.Second):
		t.Error("cancel did not close the request's stream")
	}
	for _, want := range []string{
		`{"jsonrpc":"2.0","id":1,"error":{"code":-32603,"message":"upstream HTTP 302"}}`,
		`{"jsonrpc":"2.0","id":3,"error":{"code":-32603,"message":"upstream HTTP timeout (connect or response headers)"}}`,
		`{"jsonrpc":"2.0","id":4,"error":{"code":-32603,"message":"upstream HTTP timeout (idle)"}}`,
		`{"jsonrpc":"2.0","id":6,"result":{}}`, // comments reset the idle timeout
		`"method":"notifications/subscriptions/acknowledged"`,
		`{"jsonrpc":"2.0","id":7,"error":{"code":-32603,"message":"upstream HTTP listen stream closed"}}`,
	} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %s in\n%s", want, out)
		}
	}
	if strings.Contains(out, `"id":2`) {
		t.Errorf("the cancelled request got an answer:\n%s", out)
	}
	if !strings.Contains(out2, `{"jsonrpc":"2.0","id":5,"error":{"code":-32603,"message":"upstream HTTP timeout (request)"}}`) {
		t.Errorf("comments extended the request timeout:\n%s", out2)
	}
	for _, rec := range []string{"http.status", "http.timeout", "http.listen_closed"} {
		if !strings.Contains(r.recs(), rec) {
			t.Errorf("no %s record: %s", rec, r.recs())
		}
	}
}

// Verifies: FR-040 (spec 012 AC-12: closing stdin ends an open listen stream,
// so Run returns; a listen that fails before its acknowledgment is an
// http.status failure, not http.listen_closed)
func TestRunListenEnds(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		io.ReadAll(req.Body)
		w.Header().Set("Content-Type", "text/event-stream")
		w.Write([]byte("data: {\"jsonrpc\":\"2.0\",\"method\":\"notifications/subscriptions/acknowledged\",\"params\":{}}\n\n"))
		w.(http.Flusher).Flush()
		<-req.Context().Done() // held open until the gateway closes it
	}))
	defer srv.Close()
	listen := `{"jsonrpc":"2.0","id":1,"method":"subscriptions/listen","params":{"notifications":{"toolsListChanged":true},` + m26 + `}}`
	var r rig
	start := time.Now()
	out := r.run(t, srv.URL, nil, listen, "sleep 50ms")
	if d := time.Since(start); d > 2*time.Second || strings.Contains(out, `"id":1`) || strings.Contains(r.recs(), "listen_closed") {
		t.Errorf("after %v: %s %s", d, out, r.recs())
	}
	var r2 rig
	srv.Config.Handler = http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusServiceUnavailable) })
	out = r2.run(t, srv.URL, nil, listen, "sleep 100ms")
	if !strings.Contains(out, `"message":"upstream HTTP 503"`) || r2.recs() != "http.status" {
		t.Errorf("before the acknowledgment: %s %s", out, r2.recs())
	}
	var r3 rig // a limit broken after the acknowledgment also ends the client listen, and keeps its own record
	srv.Config.Handler = http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		io.ReadAll(req.Body)
		w.Header().Set("Content-Type", "text/event-stream")
		w.Write([]byte("data: {\"jsonrpc\":\"2.0\",\"method\":\"notifications/subscriptions/acknowledged\",\"params\":{}}\n\n"))
		w.Write([]byte("data: " + strings.Repeat("x", 1<<12) + "\n\n"))
	})
	out = r3.run(t, srv.URL, func(c *Config) { c.MaxMessage = 1 << 10 }, listen, "sleep 100ms")
	if !strings.Contains(out, ListenClosed) || r3.recs() != "limit_exceeded http.listen_closed" {
		t.Errorf("after the acknowledgment: %s %s", out, r3.recs())
	}
}
