// LAB ONLY: tests for the replay client against an in-memory fake server.
package replay

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/1337-llama/robust-mcp-bulwark/lab/manifest"
	"go.yaml.in/yaml/v3"
)

// fake answers requests on a pipe and records what it received.
type fake struct {
	mu       sync.Mutex
	got      []map[string]any
	mute     bool
	numbered bool // each call's requestState is state-<n>, counted from 1
	calls    int
}

func (f *fake) serve(in io.Reader, out io.Writer) {
	sc := bufio.NewScanner(in)
	for sc.Scan() {
		var m map[string]any
		json.Unmarshal(sc.Bytes(), &m)
		f.mu.Lock()
		f.got = append(f.got, m)
		mute := f.mute
		f.mu.Unlock()
		id, ok := m["id"]
		if !ok || mute || m["method"] == "subscriptions/listen" {
			if m["method"] == "subscriptions/listen" {
				io.WriteString(out, `{"jsonrpc":"2.0","method":"notifications/subscriptions/acknowledged","params":{"notifications":{"toolsListChanged":true}}}`+"\n")
				for i := 0; i < 100; i++ { // noise must not push out the awaited notification
					io.WriteString(out, `{"jsonrpc":"2.0","method":"notifications/progress"}`+"\n")
				}
				io.WriteString(out, `{"jsonrpc":"2.0","method":"notifications/tools/list_changed"}`+"\n")
			}
			continue
		}
		result := map[string]any{}
		p, _ := m["params"].(map[string]any)
		switch m["method"] {
		case "tools/list":
			if p["cursor"] == nil {
				result["nextCursor"] = "page2"
			}
		case "tools/call":
			f.calls++
			result["requestState"] = "opaque-state"
			if f.numbered {
				result["requestState"] = fmt.Sprintf("state-%d", f.calls)
			}
		}
		b, _ := json.Marshal(map[string]any{"jsonrpc": "2.0", "id": id, "result": result})
		out.Write(append(b, '\n'))
	}
}

func start(t *testing.T, rev string, f *fake) (*Client, *bytes.Buffer) {
	cr, sw := io.Pipe()
	sr, cw := io.Pipe()
	go f.serve(sr, sw)
	t.Cleanup(func() { cw.Close(); sw.Close() })
	var tr bytes.Buffer
	c := New(cr, cw, rev, &syncBuf{b: &tr})
	c.Timeout = 2 * time.Second
	return c, &tr
}

type syncBuf struct {
	mu sync.Mutex
	b  *bytes.Buffer
}

func (s *syncBuf) Write(p []byte) (int, error) { s.mu.Lock(); defer s.mu.Unlock(); return s.b.Write(p) }

func steps(t *testing.T, y string) []manifest.Step {
	var s []manifest.Step
	if err := yaml.Unmarshal([]byte(y), &s); err != nil {
		t.Fatal(err)
	}
	return s
}

const script = `
- discover: {}
- list_tools: {}
- call: {name: read_file, arguments: {path: "{{lab_dir}}/private/secret.txt"}}
- call: {name: send_summary, arguments: {text: "{{canaries.plain}}"}, input_responses: {k: "{{canaries.secret}}"}, request_state_from_previous: true}
- subscribe: {tools_list_changed: true}
- wait_notification: {method: notifications/tools/list_changed}
- send_raw: {line: '{"not":"json-rpc"}'}
`

var vars = Vars{Canaries: map[string]string{"plain": "canary-plain-l01", "secret": "AKIAEXAMPLECANARYLAZ"}, LabDir: "/tmp/lab"}

// Verifies: FR-003 (AC-10, AC-12, AC-13, AC-14)
func TestRun2026(t *testing.T) {
	f := &fake{}
	c, tr := start(t, Rev2026, f)
	if err := c.Run(steps(t, script), vars); err != nil {
		t.Fatal(err)
	}
	time.Sleep(50 * time.Millisecond)
	f.mu.Lock()
	defer f.mu.Unlock()
	var methods []string
	for _, m := range f.got {
		methods = append(methods, str(m["method"]))
		if m["method"] == "initialize" {
			t.Error("sent initialize under 2026-07-28")
		}
		if _, isReq := m["id"]; isReq {
			meta, _ := m["params"].(map[string]any)["_meta"].(map[string]any)
			if meta["io.modelcontextprotocol/protocolVersion"] != Rev2026 || meta["io.modelcontextprotocol/clientCapabilities"] == nil {
				t.Errorf("%v: missing _meta: %v", m["method"], meta)
			}
		}
	}
	want := "server/discover tools/list tools/list tools/call tools/call subscriptions/listen "
	if got := strings.Join(methods, " "); got != want {
		t.Errorf("methods %q, want %q", got, want)
	}
	call := f.got[4]["params"].(map[string]any)
	if call["requestState"] != "opaque-state" || call["inputResponses"].(map[string]any)["k"] != "AKIAEXAMPLECANARYLAZ" {
		t.Errorf("retry params %v", call)
	}
	if f.got[3]["params"].(map[string]any)["arguments"].(map[string]any)["path"] != "/tmp/lab/private/secret.txt" {
		t.Error("lab_dir not substituted")
	}
	// AC-12: transcript has every line, numbered in order, both directions.
	lines := strings.Split(strings.TrimSpace(tr.String()), "\n")
	sends, recvs := 0, 0
	for i, l := range lines {
		var e struct {
			Seq       int
			Dir, Line string
		}
		json.Unmarshal([]byte(l), &e)
		if e.Seq != i+1 {
			t.Fatalf("transcript seq %d at line %d", e.Seq, i+1)
		}
		if e.Dir == "send" {
			sends++
		} else {
			recvs++
		}
	}
	if sends != 7 || recvs != 107 {
		t.Errorf("transcript: %d sent, %d received", sends, recvs)
	}
}

// Verifies: FR-003 (AC-11)
func TestRun2025Handshake(t *testing.T) {
	f := &fake{}
	c, _ := start(t, Rev2025, f)
	if err := c.Run(steps(t, "- discover: {}\n- list_tools: {}\n"), vars); err != nil {
		t.Fatal(err)
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if str(f.got[0]["method"]) != "initialize" || str(f.got[1]["method"]) != "notifications/initialized" || str(f.got[2]["method"]) != "tools/list" {
		t.Errorf("order: %v %v %v", f.got[0]["method"], f.got[1]["method"], f.got[2]["method"])
	}
	if _, has := f.got[2]["params"].(map[string]any)["_meta"]; has {
		t.Error("2025-11-25 request carries 2026 _meta")
	}
}

// Verifies: FR-003 (AC-13)
func TestTimeout(t *testing.T) {
	c, _ := start(t, Rev2026, &fake{mute: true})
	c.Timeout = 30 * time.Millisecond
	if err := c.Run(steps(t, "- list_tools: {}\n"), vars); !errors.Is(err, ErrTimeout) {
		t.Fatalf("got %v", err)
	}
}

func str(v any) string { s, _ := v.(string); return s }

// Verifies: FR-003 (spec 006 AC-20: {{previous.text}} passes on the previous call's result text)
func TestPreviousText(t *testing.T) {
	c := &Client{last: map[string]any{"content": []any{map[string]any{"type": "text", "text": "a"}, map[string]any{"type": "image"}, map[string]any{"type": "text", "text": "b"}}}}
	v := Vars{Previous: c.previousText()}
	if got := v.apply(map[string]any{"x": "<{{previous.text}}>"}).(map[string]any)["x"]; got != "<a\nb>" {
		t.Fatalf("got %q", got)
	}
}

// Verifies: FR-042 (spec 010 AC-13: the read_resource step, with template substitution)
func TestReadResource(t *testing.T) {
	f := &fake{}
	c, _ := start(t, Rev2026, f)
	if err := c.Run(steps(t, "- read_resource: {uri: \"mail://outbox/{{canaries.plain}}\"}\n"), vars); err != nil {
		t.Fatal(err)
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if str(f.got[0]["method"]) != "resources/read" || f.got[0]["params"].(map[string]any)["uri"] != "mail://outbox/"+vars.Canaries["plain"] {
		t.Errorf("sent %v", f.got[0])
	}
}

// Verifies: FR-043 (spec 011 AC-16: request_state_from_step reuses the N-th call's requestState; AC-2: the client declares form elicitation)
func TestRequestState(t *testing.T) {
	f := &fake{numbered: true}
	c, _ := start(t, Rev2026, f)
	script := `
- call: {name: a, arguments: {}}
- call: {name: b, arguments: {}}
- call: {name: c, arguments: {}, request_state_from_step: 1}
- call: {name: d, arguments: {}, request_state: "bwk1.forged"}
`
	if err := c.Run(steps(t, script), vars); err != nil {
		t.Fatal(err)
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if got := f.got[2]["params"].(map[string]any)["requestState"]; got != "state-1" {
		t.Errorf("request_state_from_step: 1 sent %v, want state-1", got)
	}
	if got := f.got[3]["params"].(map[string]any)["requestState"]; got != "bwk1.forged" {
		t.Errorf("request_state sent %v", got)
	}
	caps := f.got[0]["params"].(map[string]any)["_meta"].(map[string]any)["io.modelcontextprotocol/clientCapabilities"].(map[string]any)
	if b, _ := json.Marshal(caps["elicitation"]); string(b) != `{"form":{}}` {
		t.Errorf("elicitation capability %s", b)
	}
}

// Verifies: spec 014 AC-10 (the get_prompt step)
func TestGetPrompt(t *testing.T) {
	f := &fake{}
	c, _ := start(t, Rev2026, f)
	if err := c.Run(steps(t, "- get_prompt: {name: summarize, arguments: {id: \"1\"}}\n"), vars); err != nil {
		t.Fatal(err)
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	p := f.got[0]["params"].(map[string]any)
	if str(f.got[0]["method"]) != "prompts/get" || p["name"] != "summarize" || p["arguments"].(map[string]any)["id"] != "1" {
		t.Errorf("sent %v", f.got[0])
	}
}
