package pipeline

import (
	"context"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/1337-llama/robust-mcp-bulwark/internal/jsonrpc"
	"github.com/1337-llama/robust-mcp-bulwark/internal/mrtr"
	"github.com/1337-llama/robust-mcp-bulwark/internal/policy"
	"github.com/1337-llama/robust-mcp-bulwark/internal/registry"
)

const meta26 = `"_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28","io.modelcontextprotocol/clientCapabilities":{}}`

func newMRTR(enforce bool) *MRTR {
	return &MRTR{Table: &mrtr.Table{Now: func() time.Time { return time.Unix(1000, 0) }}, Enforce: enforce}
}

// ask sends a request and an input_required result through r.
func ask(t *testing.T, r *MRTR, method, params, result string) {
	s := &Session{Mode: "enforce", Revision: "2026-07-28", Method: method}
	Chain{r}.Run(context.Background(), msg(t, `{"jsonrpc":"2.0","id":1,"method":"`+method+`","params":`+params+`}`), ClientToServer, s)
	Chain{r}.Run(context.Background(), msg(t, `{"jsonrpc":"2.0","id":1,"result":`+result+`}`), ServerToClient, s)
}

func retry(t *testing.T, r *MRTR, mode, method, params string) Result {
	m := msg(t, `{"jsonrpc":"2.0","id":2,"method":"`+method+`","params":`+params+`}`)
	return Chain{r}.Run(context.Background(), m, ClientToServer, &Session{Mode: mode, Revision: "2026-07-28", Method: method})
}

// Verifies: FR-035 (spec 006 AC-13 to AC-16: retries matched, unsolicited and unmatched blocked per method, audit mode, bytes unchanged)
func TestMRTRInterceptor(t *testing.T) {
	r := newMRTR(true)
	var events int
	r.Event = func(map[string]any) { events++ }
	ask(t, r, "tools/call", `{"name":"export","arguments":{},`+meta26+`}`, `{"resultType":"input_required","inputRequests":{"api_key":{"method":"elicitation/create","params":{}}},"requestState":"st-1"}`)
	if events != 1 {
		t.Fatal("an mrtr_input_required record per entry")
	}
	ok := retry(t, r, "enforce", "tools/call", `{"name":"export","arguments":{},"inputResponses":{"api_key":{"action":"accept"}},"requestState":"st-1"}`)
	if ok.Verdict != Forward || len(ok.Controls) != 0 {
		t.Fatalf("a matched retry passes: %+v", ok)
	}
	ask(t, r, "tools/call", `{"name":"export","arguments":{}}`, `{"resultType":"input_required","inputRequests":{"api_key":{}},"requestState":"st-2"}`)
	bad := retry(t, r, "enforce", "tools/call", `{"name":"export","arguments":{},"inputResponses":{"api_key":{},"extra":{}},"requestState":"st-2"}`)
	if bad.Verdict != Block || strings.Join(bad.Controls, ",") != "mrtr:unsolicited_response" ||
		!strings.Contains(string(jsonrpc.Serialize(bad.Msg.Root)), `"isError":true`) || !strings.Contains(string(jsonrpc.Serialize(bad.Msg.Root)), "Blocked by MCP Bulwark (mrtr:unsolicited_response). The call was not sent to the server.") {
		t.Fatalf("unsolicited: %+v %s", bad, jsonrpc.Serialize(bad.Msg.Root))
	}
	for method, params := range map[string]string{"prompts/get": `{"name":"p","requestState":"nope"}`, "resources/read": `{"uri":"file:///x","inputResponses":{"k":{}}}`} {
		res := retry(t, r, "enforce", method, params)
		if res.Verdict != Block || string(jsonrpc.Serialize(res.Msg.Root)) != `{"jsonrpc":"2.0","id":2,"error":{"code":-32011,"message":"Blocked by MCP Bulwark (mrtr:unmatched_retry)"}}` {
			t.Errorf("%s: %s", method, jsonrpc.Serialize(res.Msg.Root))
		}
	}
	if w := retry(t, r, "warn", "tools/call", `{"name":"export","requestState":"nope"}`); w.Verdict != Forward || strings.Join(w.Controls, ",") != "mrtr:unmatched_retry" {
		t.Errorf("warn forwards with the control: %+v", w)
	}
	audit := newMRTR(false)
	if a := retry(t, audit, "enforce", "tools/call", `{"name":"export","requestState":"nope"}`); a.Verdict != Forward || len(a.Controls) != 0 || len(a.Findings) != 1 {
		t.Errorf("mrtr.mode audit: a finding, no control (AC-19a): %+v", a)
	}
	state := `{"name":"export","requestState":"st-\u00e9\u0041"}` // escaped differently from the server, same value
	ask(t, r, "tools/call", `{"name":"export"}`, `{"resultType":"input_required","inputRequests":{},"requestState":"st-éA"}`)
	m := msg(t, `{"jsonrpc":"2.0","id":2,"method":"tools/call","params":`+state+`}`)
	if res := (Chain{r}).Run(context.Background(), m, ClientToServer, &Session{Mode: "enforce", Revision: "2026-07-28"}); res.Msg != m || res.Verdict != Forward {
		t.Error("a retry is forwarded unchanged (AC-16)")
	}
}

// Verifies: FR-023 (spec 006 AC-8: deny text in enforce, forwarded with controls in warn, approval_required, is_retry)
func TestPolicyInterceptor(t *testing.T) {
	d := t.TempDir()
	os.WriteFile(filepath.Join(d, "p.rego"), []byte(`package bulwark.authz
deny contains "fs-workspace-only" if { some p in input.derived.fs_path; not ok(p) }
ok(p) if startswith(p.path, "/workspace/")
ask contains "retry-review" if { input.request.is_retry; input.tool.name == "export" }
`), 0o600)
	e, err := policy.Load([]string{d}, true, 0)
	if err != nil {
		t.Fatal(err)
	}
	store := registry.Store{Path: filepath.Join(t.TempDir(), "pins.json")}
	store.Update(func(f *registry.File) error {
		registry.Approve(f, "read_file", "x", map[string]any{"name": "read_file", "inputSchema": map[string]any{"required": []any{"path"}}}, nil, time.Unix(0, 0))
		registry.Approve(f, "export", "y", map[string]any{"name": "export"}, nil, time.Unix(0, 0))
		return nil
	})
	p := &Policy{Engine: e, Store: store, ServerID: "fs", Roles: map[string]map[string]string{"read_file": {"path": "fs_path"}}}
	callp := func(mode, params string) (Result, *Session) {
		s := &Session{Mode: mode, Revision: "2026-07-28"}
		return Chain{p}.Run(context.Background(), msg(t, `{"jsonrpc":"2.0","id":5,"method":"tools/call","params":`+params+`}`), ClientToServer, s), s
	}
	if r, _ := callp("enforce", `{"name":"read_file","arguments":{"path":"/workspace/a"}}`); r.Verdict != Forward {
		t.Fatalf("allowed: %+v", r)
	}
	r, s := callp("enforce", `{"name":"read_file","arguments":{"path":"/etc/passwd"}}`)
	if r.Verdict != Block || strings.Join(r.Controls, ",") != "policy:fs-workspace-only" || s.Detail["policy_decision"] != "deny" ||
		!strings.Contains(string(jsonrpc.Serialize(r.Msg.Root)), `"text":"Blocked by MCP Bulwark (policy:fs-workspace-only). The call was not sent to the server."}],"isError":true`) {
		t.Fatalf("deny: %+v %s", r, jsonrpc.Serialize(r.Msg.Root))
	}
	if r, _ := callp("enforce", `{"name":"read_file","arguments":{}}`); r.Verdict != Block {
		t.Fatal("an absent required fs_path argument denies (AC-11)")
	}
	if r, _ := callp("warn", `{"name":"read_file","arguments":{"path":"/etc/passwd"}}`); r.Verdict != Forward || strings.Join(r.Controls, ",") != "policy:fs-workspace-only" {
		t.Fatalf("warn: %+v", r)
	}
	if r, s := callp("enforce", `{"name":"export","arguments":{},"requestState":"st"}`); r.Verdict != Block || s.Detail["policy_decision"] != "approval_required" {
		t.Fatalf("ask on a retry: %+v", r)
	}
	if r, _ := callp("enforce", `{"name":"unknown_tool","arguments":{}}`); strings.Join(r.Controls, ",") != "policy:default-deny" {
		t.Fatalf("an unpinned tool is not allowed by the baseline: %+v", r)
	}
}

// Verifies: FR-035 (spec 006 AC-14: unanswered or blocked requests can't push out a real entry)
func TestMRTRPendingBounded(t *testing.T) {
	r := newMRTR(true)
	for i := 0; i < 300; i++ { // calls that are blocked later or never answered
		m := msg(t, `{"jsonrpc":"2.0","id":"x`+strconv.Itoa(i)+`","method":"tools/call","params":{"name":"other"}}`)
		Chain{r}.Run(context.Background(), m, ClientToServer, &Session{Mode: "enforce", Revision: "2026-07-28"})
	}
	ask(t, r, "tools/call", `{"name":"export"}`, `{"resultType":"input_required","inputRequests":{"k":{}},"requestState":"s"}`)
	if res := retry(t, r, "enforce", "tools/call", `{"name":"export","inputResponses":{"k":{}},"requestState":"s"}`); res.Verdict != Forward {
		t.Fatalf("a real retry after 300 unanswered calls: %+v", res)
	}
	if len(r.pending) > 256 || len(r.order) > 256 {
		t.Fatalf("pending %d, order %d", len(r.pending), len(r.order))
	}
}

// Verifies: FR-023 (DESIGN.md §6.6: under 2026-07-28 a block result carries resultType complete; arguments may be omitted)
func TestBlockReplyAndNoArguments(t *testing.T) {
	m := msg(t, `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"t"}}`)
	r26, _ := blockReply(m, "policy:x", "2026-07-28")
	r25, _ := blockReply(m, "policy:x", "2025-11-25")
	if !strings.Contains(string(jsonrpc.Serialize(r26.Root)), `"resultType":"complete"`) || strings.Contains(string(jsonrpc.Serialize(r25.Root)), "resultType") {
		t.Fatalf("%s / %s", jsonrpc.Serialize(r26.Root), jsonrpc.Serialize(r25.Root))
	}
	e, err := policy.Load(nil, true, 0)
	if err != nil {
		t.Fatal(err)
	}
	store := registry.Store{Path: filepath.Join(t.TempDir(), "pins.json")}
	store.Update(func(f *registry.File) error {
		registry.Approve(f, "t", "x", map[string]any{"name": "t"}, nil, time.Unix(0, 0))
		return nil
	})
	obs := &registry.ObservedStore{Path: filepath.Join(t.TempDir(), "obs.json")}
	p := &Policy{Engine: e, Store: store, ServerID: "s", Observed: obs}
	for _, mode := range []string{"warn", "enforce"} {
		if res := (Chain{p}).Run(context.Background(), m, ClientToServer, &Session{Mode: mode, Revision: "2026-07-28"}); res.Verdict != Forward || res.Err != nil {
			t.Fatalf("%s: a call without arguments: %+v", mode, res)
		}
	}
}
