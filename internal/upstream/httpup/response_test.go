package httpup

import (
	"strings"
	"testing"
	"time"

	"github.com/1337-llama/robust-mcp-bulwark/internal/jsonrpc"
)

type rec struct {
	lines  []string
	events []string
}

func newStream(t *testing.T, req string, r *rec) *stream {
	t.Helper()
	m, err := jsonrpc.Parse([]byte(req), 64)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Unix(0, 0)
	return &stream{req: m, listen: m.Method == "subscriptions/listen", max: 1 << 10, depth: 64, perSecond: 3, now: func() time.Time { return now },
		emit:  func(b []byte) { r.lines = append(r.lines, string(b)) },
		audit: func(e string, d map[string]any) { r.events = append(r.events, e) }}
}

const call = `{"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"t","arguments":{},"_meta":{"progressToken":"p1","io.modelcontextprotocol/protocolVersion":"2026-07-28"}}}`

// Verifies: FR-040 (spec 012 AC-8 to AC-10: JSON and SSE answers, stray messages, limits, encodings, statuses)
func TestResponses(t *testing.T) {
	sse := func(msgs ...string) string {
		var b strings.Builder
		for _, m := range msgs {
			b.WriteString("event: message\ndata: " + strings.ReplaceAll(m, "\n", "\ndata: ") + "\n\n")
		}
		return b.String()
	}
	const ok = `{"jsonrpc":"2.0","id":5,"result":{"content":[]}}`
	cases := []struct {
		name             string
		status           int
		ctype, enc, body string
		req              string
		lines, events    string // joined with " | "
	}{
		{"json", 200, "application/json; charset=utf-8", "", ok, call, ok, ""},
		{"sse with progress", 200, "text/event-stream", "", sse(`{"jsonrpc":"2.0","method":"notifications/progress","params":{"progressToken":"p1","progress":1}}`, `{"jsonrpc":"2.0","method":"notifications/message","params":{"level":"info","data":"x"}}`, "{\n \"jsonrpc\": \"2.0\", \"id\": 5,\n \"result\": {}\n}", `{"jsonrpc":"2.0","method":"notifications/message","params":{}}`),
			call, `{"jsonrpc":"2.0","method":"notifications/progress","params":{"progressToken":"p1","progress":1}} | {"jsonrpc":"2.0","method":"notifications/message","params":{"level":"info","data":"x"}} | {"jsonrpc":"2.0","id":5,"result":{}}`, ""},
		{"strays dropped", 200, "text/event-stream", "", sse(`{"jsonrpc":"2.0","method":"notifications/tools/list_changed"}`, `{"jsonrpc":"2.0","method":"notifications/progress","params":{"progressToken":"other","progress":1}}`, `{"jsonrpc":"2.0","id":6,"result":{}}`, `{"jsonrpc":"2.0","id":9,"method":"sampling/createMessage","params":{}}`, `not json`, ok),
			call, ok, "http.unexpected_message | http.unexpected_message | http.unexpected_message | http.unexpected_message | http.unexpected_message"},
		{"listen drops request-scoped", 200, "text/event-stream", "", sse(`{"jsonrpc":"2.0","method":"notifications/tools/list_changed","params":{"_meta":{"io.modelcontextprotocol/subscriptionId":1}}}`, `{"jsonrpc":"2.0","method":"notifications/progress","params":{"progressToken":"p1","progress":1}}`, `{"jsonrpc":"2.0","id":1,"result":{}}`),
			`{"jsonrpc":"2.0","id":1,"method":"subscriptions/listen","params":{"notifications":{"toolsListChanged":true}}}`, `{"jsonrpc":"2.0","method":"notifications/tools/list_changed","params":{"_meta":{"io.modelcontextprotocol/subscriptionId":1}}} | {"jsonrpc":"2.0","id":1,"result":{}}`, "http.unexpected_message"},
		{"gzip refused", 200, "application/json", "gzip", ok, call, `{"jsonrpc":"2.0","id":5,"error":{"code":-32010,"message":"upstream HTTP response limit: Content-Encoding gzip"}}`, "limit_exceeded"},
		{"identity allowed", 200, "application/json", "identity", ok, call, ok, ""},
		{"redirect", 302, "text/html", "", "moved", call, `{"jsonrpc":"2.0","id":5,"error":{"code":-32603,"message":"upstream HTTP 302"}}`, "http.status"},
		{"400 JSON-RPC error", 400, "application/json", "", `{"jsonrpc":"2.0","id":5,"error":{"code":-32020,"message":"Header mismatch"}}`, call, `{"jsonrpc":"2.0","id":5,"error":{"code":-32020,"message":"Header mismatch"}}`, ""},
		{"404 JSON-RPC error", 404, "application/json", "", `{"jsonrpc":"2.0","id":5,"error":{"code":-32601,"message":"Method not found"}}`, call, `{"jsonrpc":"2.0","id":5,"error":{"code":-32601,"message":"Method not found"}}`, ""},
		{"404 page", 404, "text/html", "", "<h1>no</h1>", call, `{"jsonrpc":"2.0","id":5,"error":{"code":-32603,"message":"upstream HTTP 404"}}`, "http.status"},
		{"400 for another id", 400, "application/json", "", `{"jsonrpc":"2.0","id":4,"error":{"code":-32020,"message":"x"}}`, call, `{"jsonrpc":"2.0","id":5,"error":{"code":-32603,"message":"upstream HTTP 400"}}`, "http.status"},
		{"500", 500, "application/json", "", ok, call, `{"jsonrpc":"2.0","id":5,"error":{"code":-32603,"message":"upstream HTTP 500"}}`, "http.status"},
		{"other content type", 200, "text/plain", "", ok, call, `{"jsonrpc":"2.0","id":5,"error":{"code":-32603,"message":"upstream HTTP 200 with content type text/plain"}}`, "http.status"},
		{"JSON not the response", 200, "application/json", "", `{"jsonrpc":"2.0","id":6,"result":{}}`, call, `{"jsonrpc":"2.0","id":5,"error":{"code":-32603,"message":"upstream HTTP 200 without the response"}}`, "http.unexpected_message | http.status"},
		{"stream ends early", 200, "text/event-stream", "", sse(`{"jsonrpc":"2.0","method":"notifications/message","params":{}}`), call, `{"jsonrpc":"2.0","method":"notifications/message","params":{}} | {"jsonrpc":"2.0","id":5,"error":{"code":-32603,"message":"upstream HTTP 200 without the response"}}`, "http.status"},
		{"JSON too big", 200, "application/json", "", `{"jsonrpc":"2.0","id":5,"result":{"x":"` + strings.Repeat("a", 2000) + `"}}`, call, `{"jsonrpc":"2.0","id":5,"error":{"code":-32010,"message":"upstream HTTP response limit: message size"}}`, "limit_exceeded"},
		{"stream too big", 200, "text/event-stream", "", strings.Repeat(sse(`{"jsonrpc":"2.0","method":"notifications/message","params":{"x":"`+strings.Repeat("a", 200)+`"}}`), 6), call, "", "limit_exceeded"},
		{"notification flood", 200, "text/event-stream", "", strings.Repeat(sse(`{"jsonrpc":"2.0","method":"notifications/message","params":{}}`), 4), call, "", "limit_exceeded"},
	}
	for _, c := range cases {
		var r rec
		s := newStream(t, c.req, &r)
		s.read(c.status, c.ctype, c.enc, strings.NewReader(c.body), func() {})
		lines := strings.Join(r.lines, " | ")
		if c.name == "stream too big" || c.name == "notification flood" { // what came before the limit is delivered; the request then ends
			if !strings.HasSuffix(lines, `"error":{"code":-32010,"message":"upstream HTTP response limit: `+map[string]string{"stream too big": "response size", "notification flood": "notification rate"}[c.name]+`"}}`) {
				t.Errorf("%s: lines %s", c.name, lines)
			}
		} else if lines != c.lines {
			t.Errorf("%s: lines\n%s\nwant\n%s", c.name, lines, c.lines)
		}
		if got := strings.Join(r.events, " | "); got != c.events {
			t.Errorf("%s: records %q, want %q", c.name, got, c.events)
		}
	}
}
