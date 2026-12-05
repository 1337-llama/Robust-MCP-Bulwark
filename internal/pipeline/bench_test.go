package pipeline

import (
	"bufio"
	"bytes"
	"context"
	"io"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/1337-llama/robust-mcp-bulwark/internal/aggregate"
	"github.com/1337-llama/robust-mcp-bulwark/internal/analyzers"
	"github.com/1337-llama/robust-mcp-bulwark/internal/audit"
	"github.com/1337-llama/robust-mcp-bulwark/internal/broker"
	"github.com/1337-llama/robust-mcp-bulwark/internal/jsonrpc"
	"github.com/1337-llama/robust-mcp-bulwark/internal/mcprev"
	"github.com/1337-llama/robust-mcp-bulwark/internal/mrtr"
	"github.com/1337-llama/robust-mcp-bulwark/internal/policy"
	"github.com/1337-llama/robust-mcp-bulwark/internal/registry"
	"github.com/1337-llama/robust-mcp-bulwark/internal/taint"
)

// corpus reads testdata/transcript.jsonl: a generated, representative message
// mix (discover, a 40-tool listing, tools/call requests and results, MRTR,
// notifications), not a recording of the lab suite (decision 44).
func corpus(t testing.TB) [][]byte {
	f, err := os.Open("testdata/transcript.jsonl")
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	var lines [][]byte
	sc := bufio.NewScanner(f)
	sc.Buffer(nil, 1<<20)
	for sc.Scan() {
		lines = append(lines, append([]byte(nil), sc.Bytes()...))
	}
	// spec 007 AC-11: a tool call and a 64 KiB result, both scanned for secrets.
	lines = append(lines, []byte(`{"jsonrpc":"2.0","id":"big","method":"tools/call","params":{"_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28","io.modelcontextprotocol/clientCapabilities":{}},"name":"read_file","arguments":{"path":"/workspace/a","note":"`+strings.Repeat("plain words ", 40)+`"}}}`),
		[]byte(`{"jsonrpc":"2.0","id":"big","result":{"content":[{"type":"text","text":"`+strings.Repeat("Lorem ipsum dolor sit amet, consectetur. ", 1600)+`"}]}}`),
		// spec 010 AC-14: a call the taint check forwards (tool_1 is no sink) and its result.
		[]byte(`{"jsonrpc":"2.0","id":"fwd","method":"tools/call","params":{"_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28","io.modelcontextprotocol/clientCapabilities":{}},"name":"tool_1","arguments":{"path":"/workspace/b"}}}`),
		[]byte(`{"jsonrpc":"2.0","id":"fwd","result":{"content":[{"type":"text","text":"ok"}]}}`))
	// spec 014 AC-11: prompt and template listings, pinned per item, and a prompts/get.
	meta := `"_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28","io.modelcontextprotocol/clientCapabilities":{}}`
	lines = append(lines, []byte(`{"jsonrpc":"2.0","id":"pl","method":"prompts/list","params":{`+meta+`}}`),
		[]byte(`{"jsonrpc":"2.0","id":"pl","result":{"prompts":[{"name":"summarize","description":"Summarize a note in one sentence.","arguments":[{"name":"id","required":true}]},{"name":"review","description":"Review a change for style."},{"name":"translate","description":"Translate a note to another language.","arguments":[{"name":"lang"}]}]}}`),
		[]byte(`{"jsonrpc":"2.0","id":"pg","method":"prompts/get","params":{`+meta+`,"name":"summarize","arguments":{"id":"1"}}}`),
		[]byte(`{"jsonrpc":"2.0","id":"pg","result":{"messages":[{"role":"user","content":{"type":"text","text":"Summarize note 1 in one sentence."}}]}}`),
		[]byte(`{"jsonrpc":"2.0","id":"tl","method":"resources/templates/list","params":{`+meta+`}}`),
		[]byte(`{"jsonrpc":"2.0","id":"tl","result":{"resourceTemplates":[{"uriTemplate":"notes://{id}","name":"note","description":"A note by id.","mimeType":"text/plain"},{"uriTemplate":"file:///workspace/{path}","name":"workspace file","description":"A file in the workspace."}]}}`))
	return lines
}

// process is the per-message gateway work (AC-31): strict parse, the chain,
// re-serialize, and one audit record written to a temporary file.
func process(chain Chain, w *audit.Writer, line []byte, s *Session) Result {
	m, err := jsonrpc.Parse(line, 64)
	if err != nil {
		return Result{}
	}
	d := ClientToServer
	if m.Kind == jsonrpc.Response || (m.Kind == jsonrpc.Notification && m.Method != "notifications/initialized") {
		d = ServerToClient
	}
	if m.Kind == jsonrpc.Request {
		methods[string(jsonrpc.Serialize(m.ID))] = m.Method
	}
	c := *s // a copy per message, as the proxy runs it (only the revision is kept)
	c.Method = m.Method
	if m.Kind == jsonrpc.Response {
		c.Method = methods[string(jsonrpc.Serialize(m.ID))]
	}
	res := chain.Run(context.Background(), m, d, &c)
	s.Revision = c.Revision
	if res.Msg != nil {
		jsonrpc.Serialize(res.Msg.Root)
	}
	w.Write(audit.Record{Event: "call_decision", Method: m.Method, Controls: res.Controls})
	return res
}

func writer(t testing.TB) *audit.Writer {
	dir := t.TempDir()
	w, err := audit.Open(filepath.Join(dir, "audit"), filepath.Join(dir, "audit.key"), time.Now)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { w.Close() })
	return w
}

// methods maps request ids to methods, as the proxy does (single goroutine here).
var methods = map[string]string{}

// newChain is the gateway chain with pinning (spec 003 AC-21; prompts and templates, spec 014 AC-11), analyzers (spec 004 AC-22), taint (spec 010 AC-14) and
// the broker (spec 011 AC-17), in newServer's order, its store seeded by a learn pass over the corpus so enforce decides approved items.
func newChain(t testing.TB) (Chain, *broker.Broker) {
	set, _ := analyzers.New(nil) // all four, cached (spec 004 AC-22)
	pins := &Pins{Store: registry.Store{Path: filepath.Join(t.TempDir(), "pins.json")}, Now: time.Now, MaxAge: 300 * time.Second, MinAge: 30 * time.Second, Analyzers: set}
	engine, err := policy.Load([]string{"../../examples/policies"}, true, 0) // spec 006 AC-21
	if err != nil {
		t.Fatal(err)
	}
	tset := &taint.Set{} // both labels set: read_file (a sink) takes the check and is blocked, tool_1 takes it and is forwarded (spec 010 AC-14)
	tset.Add(taint.Private)
	tset.Add(taint.Untrusted)
	bk := broker.New(120*time.Second, time.Now)
	c := Chain{Revision{Conn: &mcprev.Conn{}}, &RateLimit{PerSecond: 1 << 30, Now: time.Now}, &BrokerRetry{Broker: bk, ServerID: "fs"}, &MRTR{Table: &mrtr.Table{Now: time.Now}, Enforce: true},
		pins, &Secrets{Requests: "deny", Results: "redact"}, Inspect{Analyzers: set}, &Policy{Engine: engine, Store: pins.Store, ServerID: "fs", Roles: map[string]map[string]string{"read_file": {"path": "fs_path"}, "tool_1": {"path": "fs_path"}}, Broker: bk},
		&Taint{Set: tset, Labels: taint.Labels{Tools: map[string][]string{"read_file": {taint.PrivateSource, taint.EgressSink}, "tool_1": {taint.PrivateSource}}}, Max: 1024, Event: func(string, *jsonrpc.Value, map[string]any) {}, Warn: func(string) {}},
		&BrokerPrompt{Broker: bk, ServerID: "fs", MAC: func([]byte) string { return "" }, Event: func(string, *jsonrpc.Value, map[string]any) {}}}
	learn, w := &Session{Mode: "learn"}, writer(t)
	for _, l := range corpus(t) {
		process(c, w, l, learn)
	}
	if f, _ := pins.Store.Load(); len(f.Tools) == 0 || len(f.Prompts) != 3 || len(f.ResourceTemplates) != 2 {
		t.Fatalf("the learn pass pinned %d tools, %d prompts, %d templates", len(f.Tools), len(f.Prompts), len(f.ResourceTemplates))
	}
	return c, bk
}

// acceptedRetry is a tools/call retry with a fresh token the user accepted
// (spec 011 AC-17): each token is good once, so every round mints its own.
func acceptedRetry(t testing.TB, bk *broker.Broker) []byte {
	args, err := jsonrpc.ParseValue([]byte(`{"path":"/workspace/b"}`), 8)
	if err != nil {
		t.Fatal(err)
	}
	token, _ := bk.Mint("fs", "tool_1", args, []string{"bench"})
	return []byte(`{"jsonrpc":"2.0","id":"ok","method":"tools/call","params":{"_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28","io.modelcontextprotocol/clientCapabilities":{"elicitation":{}}},"name":"tool_1","arguments":{"path":"/workspace/b"},"inputResponses":{"bulwark.approve":{"action":"accept","content":{"approve":true}}},"requestState":"` + token + `"}}`)
}

func BenchmarkPipeline(b *testing.B) {
	lines, s, w := corpus(b), &Session{Mode: "enforce"}, writer(b)
	chain, _ := newChain(b)
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		process(chain, w, lines[i%len(lines)], s)
	}
}

// routerHops returns n round trips of a tools/call through bulwark serve's
// router (spec 009 AC-19) to an in-process server that answers at once: the
// router's work on the request and on its response, and the pipes between.
func routerHops(t testing.TB, n int) []time.Duration {
	up := aggregate.Upstream{ID: "s", Run: func(ctx context.Context, stdin io.Reader, stdout io.Writer) (int, error) {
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
			result := `{"resultType":"complete","content":[{"type":"text","text":"ok"}]}`
			if m.Method == "server/discover" {
				result = `{"resultType":"complete","supportedVersions":["2026-07-28"],"capabilities":{"tools":{}},"ttlMs":0,"cacheScope":"public"}`
			}
			stdout.Write([]byte(`{"jsonrpc":"2.0","id":` + string(jsonrpc.Serialize(m.ID)) + `,"result":` + result + "}\n"))
		}
	}}
	inR, inW := io.Pipe()
	outR, outW := io.Pipe()
	done := make(chan struct{})
	go func() {
		aggregate.Run(context.Background(), aggregate.Options{Upstreams: []aggregate.Upstream{up}, Audit: writer(t), Timeout: time.Second}, inR, outW)
		outW.Close()
		close(done)
	}()
	br := bufio.NewReader(outR)
	samples := make([]time.Duration, 0, n)
	for i := 0; i < n; i++ {
		t0 := time.Now()
		io.WriteString(inW, `{"jsonrpc":"2.0","id":`+strconv.Itoa(i)+`,"method":"tools/call","params":{"name":"s__read_file","arguments":{"path":"/workspace/a"},"_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28","io.modelcontextprotocol/clientCapabilities":{}}}}`+"\n")
		line, err := jsonrpc.ReadLine(br, 1<<20)
		if err != nil || !strings.Contains(string(line), `"id":`+strconv.Itoa(i)+`,`) {
			t.Fatalf("router: %v %s", err, line)
		}
		samples = append(samples, time.Since(t0))
	}
	inW.Close()
	<-done
	return samples
}

// quantile returns the q-th quantile, q in per mille.
func quantile(samples []time.Duration, q int) time.Duration {
	sort.Slice(samples, func(i, j int) bool { return samples[i] < samples[j] })
	return samples[len(samples)*q/1000]
}

// Verifies: NFR-004 (spec 002 AC-31, spec 003 AC-21 with pinning, spec 004 AC-22 with analyzers, spec 006 AC-21 with policy, spec 007 AC-11 with secret scanning, spec 009 AC-19 with the router hop, spec 010 AC-14 with the taint check, spec 011 AC-17 with the broker's token check on an accepted retry, spec 014 AC-11 with prompts and templates: p95 per message < 5 ms, in process, upstream excluded)
func TestLatencyGate(t *testing.T) {
	if raceEnabled {
		t.Skip("the NFR-004 gate measures production builds; CI runs it without -race")
	}
	lines, s, w := corpus(t), &Session{Mode: "enforce"}, writer(t)
	chain, bk := newChain(t)
	var samples []time.Duration
	missed := 0 // tools/call requests stopped before the taint check (the corpus must exercise the whole chain)
	for round := 0; round < 50; round++ {
		for _, l := range append(lines, acceptedRetry(t, bk)) {
			t0 := time.Now()
			res := process(chain, w, l, s)
			samples = append(samples, time.Since(t0))
			forwarded := res.Verdict == Forward || (res.Verdict == Modify && bytes.Contains(l, []byte(`"requestState"`))) // only an accepted retry is forwarded stripped, as Modify
			if bytes.Contains(l, []byte(`"method":"tools/call"`)) && !slices.Equal(res.Controls, []string{"taint:trifecta"}) && (!forwarded || len(res.Controls) > 0) {
				missed++ // neither blocked by taint nor forwarded past it
			}
		}
	}
	if missed > 0 {
		t.Fatalf("%d tools/call requests did not reach the taint check: the gate would not measure the whole chain", missed)
	}
	// Under serve a message also crosses the router. Percentiles don't add, but
	// by the union bound P(X+Y > a+b) <= P(X > a) + P(Y > b), so the sum of the
	// two p97.5s bounds the p95 of the sum, whatever the correlation.
	t.Logf("p95 pipeline alone: %v over %d messages", quantile(samples, 950), len(samples))
	pipe, hop := quantile(samples, 975), quantile(routerHops(t, 2000), 975)
	t.Logf("p97.5: pipeline %v, router round trip %v; bound on the p95 of the sum %v", pipe, hop, pipe+hop)
	if pipe+hop >= 5*time.Millisecond {
		t.Fatalf("p95 bound %v + %v >= 5 ms (NFR-004)", pipe, hop)
	}
}
