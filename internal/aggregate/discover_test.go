package aggregate

import (
	"bufio"
	"context"
	"encoding/json"
	"io"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/1337-llama/robust-mcp-bulwark/internal/jsonrpc"
)

const meta = `"_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28","io.modelcontextprotocol/clientCapabilities":{}}`

// fakeServer stands in for one server behind its pipeline: it answers each
// request with handle's result (raw JSON), or with an error if handle returns "".
func fakeServer(id string, handle func(method string, params *jsonrpc.Value) string) Upstream {
	return Upstream{ID: id, Run: func(ctx context.Context, stdin io.Reader, stdout io.Writer) (int, error) {
		br := bufio.NewReader(stdin)
		for {
			line, err := jsonrpc.ReadLine(br, 1<<20)
			if err != nil {
				return 0, nil
			}
			m, err := jsonrpc.Parse(line, 64)
			if err != nil || m.Kind != jsonrpc.Request {
				continue
			}
			res := handle(m.Method, m.Root.Get("params"))
			idb := jsonrpc.Serialize(m.ID)
			if res == "" {
				stdout.Write(append(jsonrpc.ErrorResponse(m.ID, jsonrpc.CodeMethodNotFound, "Method not found", nil), '\n'))
				continue
			}
			stdout.Write([]byte(`{"jsonrpc":"2.0","id":` + string(idb) + `,"result":` + res + "}\n"))
		}
	}}
}

func discoverer(result string) func(string, *jsonrpc.Value) string {
	return func(method string, _ *jsonrpc.Value) string {
		if method == "server/discover" {
			return result
		}
		return ""
	}
}

// client is an interactive serve session for tests.
type client struct {
	t    *testing.T
	in   *io.PipeWriter
	got  chan map[string]any
	done chan struct{}
	rec  *recorder
	r    *router
}

func open(t *testing.T, o Options) *client {
	t.Helper()
	c := &client{t: t, got: make(chan map[string]any, 256), done: make(chan struct{}), rec: &recorder{}}
	o.Audit = c.rec
	ready := make(chan struct{})
	o.testHook = func(r *router) { c.r = r; close(ready) }
	if o.Timeout == 0 {
		o.Timeout = 2 * time.Second
	}
	inR, inW := io.Pipe()
	outR, outW := io.Pipe()
	c.in = inW
	go func() { Run(context.Background(), o, inR, outW); outW.Close(); close(c.done) }()
	<-ready
	go func() {
		br := bufio.NewReader(outR)
		for {
			l, err := br.ReadBytes('\n')
			if err != nil {
				close(c.got)
				return
			}
			var m map[string]any
			if json.Unmarshal(l, &m) != nil {
				t.Errorf("client got invalid JSON %q", l)
			}
			c.got <- m
		}
	}()
	return c
}

func (c *client) send(lines ...string) {
	for _, l := range lines {
		c.in.Write([]byte(l + "\n"))
	}
}

func (c *client) next() map[string]any {
	c.t.Helper()
	select {
	case m := <-c.got:
		return m
	case <-time.After(5 * time.Second):
		c.t.Fatal("no message from serve")
	}
	return nil
}

// call sends one request and returns its response.
func (c *client) call(line string) map[string]any {
	c.t.Helper()
	c.send(line)
	return c.next()
}

func (c *client) close() {
	c.in.Close()
	<-c.done
}

// session sends lines, waits for want messages, and closes the session.
func session(t *testing.T, o Options, lines []string, want int) ([]map[string]any, *recorder) {
	t.Helper()
	c := open(t, o)
	c.send(lines...)
	var res []map[string]any
	for len(res) < want {
		res = append(res, c.next())
	}
	c.close()
	return res, c.rec
}

// Verifies: FR-041 (spec 009 AC-4: 2026-07-28 only, -32022 with data.supported and data.requested)
func TestRevisionRefused(t *testing.T) {
	ups := []Upstream{fakeServer("a", discoverer(`{"resultType":"complete","supportedVersions":["2026-07-28"],"capabilities":{},"ttlMs":0,"cacheScope":"public"}`))}
	res, rec := session(t, Options{Upstreams: ups}, []string{
		`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-11-25","capabilities":{},"clientInfo":{"name":"c","version":"1"}}}`,
		`{"jsonrpc":"2.0","id":2,"method":"tools/list","params":{"_meta":{"io.modelcontextprotocol/protocolVersion":"2025-11-25"}}}`,
		`{"jsonrpc":"2.0","id":3,"method":"tools/list","params":{}}`,
	}, 3)
	want := map[float64]string{1: "2025-11-25", 2: "2025-11-25", 3: ""}
	for _, m := range res {
		e, _ := m["error"].(map[string]any)
		d, _ := e["data"].(map[string]any)
		if e["code"] != float64(-32022) || d["requested"] != want[m["id"].(float64)] || len(d["supported"].([]any)) != 1 || d["supported"].([]any)[0] != "2026-07-28" {
			t.Errorf("response %v", m)
		}
	}
	if n := strings.Count(strings.Join(rec.events(), ","), "revision_refused"); n != 3 {
		t.Errorf("%d revision_refused records", n)
	}
}

// Verifies: FR-041 (spec 009 AC-5, AC-16 on startup: the synthesized discover; spec 012 AC-15: a result without 2026-07-28 is down, reason revision)
func TestDiscover(t *testing.T) {
	ups := []Upstream{
		fakeServer("b", discoverer(`{"resultType":"complete","supportedVersions":["2026-07-28"],"capabilities":{"tools":{"listChanged":true},"experimental":{"x":{}},"logging":{}},"instructions":"Use b carefully.","ttlMs":60000,"cacheScope":"public"}`)),
		fakeServer("a", discoverer(`{"resultType":"complete","supportedVersions":["2026-07-28"],"capabilities":{"resources":{"subscribe":true},"completions":{},"prompts":{}},"instructions":"A notes.","ttlMs":5000,"cacheScope":"private"}`)),
		fakeServer("old", discoverer("")), // Method not found: a pre-2026-07-28 server
		fakeServer("only2025", discoverer(`{"resultType":"complete","supportedVersions":["2025-11-25"],"capabilities":{}}`)), // spec 012 AC-15
		fakeServer("quiet", func(string, *jsonrpc.Value) string {
			return `{"resultType":"complete","supportedVersions":["2026-07-28"],"capabilities":{},"ttlMs":1,"cacheScope":"public"}`
		}),
	}
	res, rec := session(t, Options{Upstreams: ups, Version: "1.2.3"}, []string{`{"jsonrpc":"2.0","id":"d","method":"server/discover","params":{` + meta + `}}`}, 1)
	r, _ := res[0]["result"].(map[string]any)
	if r == nil {
		t.Fatalf("no result: %v", res[0])
	}
	caps, _ := json.Marshal(r["capabilities"])
	if string(caps) != `{"completions":{},"prompts":{},"resources":{"subscribe":true},"tools":{"listChanged":true}}` {
		t.Errorf("capabilities %s", caps)
	}
	if r["instructions"] != "[b]\nUse b carefully.\n\n[a]\nA notes." {
		t.Errorf("instructions %q", r["instructions"])
	}
	if r["ttlMs"] != float64(1) || r["cacheScope"] != "private" || r["resultType"] != "complete" {
		t.Errorf("cache fields %v %v %v", r["ttlMs"], r["cacheScope"], r["resultType"])
	}
	if v, _ := json.Marshal(r["supportedVersions"]); string(v) != `["2026-07-28"]` {
		t.Errorf("supportedVersions %s", v)
	}
	info := r["_meta"].(map[string]any)["io.modelcontextprotocol/serverInfo"].(map[string]any)
	if info["name"] != "bulwark" || info["version"] != "1.2.3" {
		t.Errorf("serverInfo %v", info)
	}
	var downs []string
	for _, x := range rec.recs {
		if x.Event == "server_down" {
			downs = append(downs, x.Detail["server_id"].(string)+":"+x.Reason)
		}
	}
	sort.Strings(downs) // the probes run at once
	if down := strings.Join(downs, " "); down != "old:revision only2025:revision" {
		t.Errorf("server_down records %q", down)
	}
}
