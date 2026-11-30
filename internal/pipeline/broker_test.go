package pipeline

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/1337-llama/robust-mcp-bulwark/internal/broker"
	"github.com/1337-llama/robust-mcp-bulwark/internal/jsonrpc"
	"github.com/1337-llama/robust-mcp-bulwark/internal/policy"
	"github.com/1337-llama/robust-mcp-bulwark/internal/registry"
)

func capsMeta(caps string) string {
	return `"_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28","io.modelcontextprotocol/clientCapabilities":` + caps + `}`
}

// Verifies: FR-043 (spec 011 AC-2: eligibility by mode, revision and the form elicitation capability)
func TestBrokerEligible(t *testing.T) {
	for _, c := range []struct {
		mode, rev, caps string
		want            bool
	}{
		{"enforce", "2026-07-28", `{"elicitation":{}}`, true},
		{"enforce", "2026-07-28", `{"elicitation":{"form":{}}}`, true},
		{"enforce", "2026-07-28", `{"elicitation":{"form":{},"url":{}}}`, true},
		{"enforce", "2026-07-28", `{"elicitation":{"url":{}}}`, false},
		{"enforce", "2026-07-28", `{"elicitation":true}`, false},
		{"enforce", "2026-07-28", `{}`, false},
		{"enforce", "2025-11-25", `{"elicitation":{}}`, false},
		{"warn", "2026-07-28", `{"elicitation":{}}`, false},
		{"learn", "2026-07-28", `{"elicitation":{}}`, false},
	} {
		m := msg(t, `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"send",`+capsMeta(c.caps)+`}}`)
		if got := eligible(m, &Session{Mode: c.mode, Revision: c.rev}); got != c.want {
			t.Errorf("%s %s %s: %v", c.mode, c.rev, c.caps, got)
		}
	}
}

// Verifies: FR-043 (spec 011 AC-2: an eligible ask is left to the broker, and blocked if nothing answers it; any other ask stays v0.1's deny, and warn forwards)
func TestPolicyAsk(t *testing.T) {
	d := t.TempDir()
	os.WriteFile(filepath.Join(d, "p.rego"), []byte("package bulwark.authz\nask contains \"mail-approval\" if input.tool.name == \"send\"\nask contains \"a-second\" if input.tool.name == \"send\"\n"), 0o600)
	e, err := policy.Load([]string{d}, true, 0)
	if err != nil {
		t.Fatal(err)
	}
	store := registry.Store{Path: filepath.Join(t.TempDir(), "pins.json")}
	store.Update(func(f *registry.File) error {
		registry.Approve(f, "send", "x", map[string]any{"name": "send"}, nil, time.Unix(0, 0))
		return nil
	})
	b := broker.New(time.Minute, time.Now)
	call := func(p *Policy, mode, caps string) (Result, *Session) {
		s := &Session{Mode: mode, Revision: "2026-07-28"}
		return Chain{p}.Run(context.Background(), msg(t, `{"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"send","arguments":{},`+capsMeta(caps)+`}}`), ClientToServer, s), s
	}
	// Policy leaves the ask to BrokerPrompt. Without it in the chain, the chain fails closed.
	r, s := call(&Policy{Engine: e, Store: store, ServerID: "mail", Broker: b}, "enforce", `{"elicitation":{}}`)
	if r.Verdict != Block || r.Err == nil || len(r.Controls) != 0 || strings.Join(s.Ask, ",") != "a-second,mail-approval" || s.Detail["policy_decision"] != "approval_required" {
		t.Errorf("eligible, no prompt in the chain: %+v ask %v", r, s.Ask)
	}
	for name, p := range map[string]*Policy{"broker off": {Engine: e, Store: store, ServerID: "mail"}, "no form": {Engine: e, Store: store, ServerID: "mail", Broker: b}} {
		caps := `{"elicitation":{}}`
		if name == "no form" {
			caps = `{}`
		}
		if r, s := call(p, "enforce", caps); r.Verdict != Block || s.Ask != nil || strings.Join(r.Controls, ",") != "policy:a-second,policy:mail-approval" {
			t.Errorf("%s: %+v ask %v", name, r, s.Ask)
		}
	}
	if r, s := call(&Policy{Engine: e, Store: store, ServerID: "mail", Broker: b}, "warn", `{"elicitation":{}}`); r.Verdict != Forward || s.Ask != nil || len(r.Controls) != 2 {
		t.Errorf("warn: %+v ask %v", r, s.Ask)
	}
}

func args(t *testing.T, s string) *jsonrpc.Value {
	v, err := jsonrpc.ParseValue([]byte(s), 16)
	if err != nil {
		t.Fatal(err)
	}
	return v
}

// Verifies: FR-043, FR-029 (spec 011 AC-4, AC-5: every key, each value cut on its own at 256 bytes with a marker, terminal-safe, and the 4 KiB limit)
func TestPromptMessage(t *testing.T) {
	long := strings.Repeat("€", 100) // 300 bytes of 3-byte characters: 256 falls inside one, so the cut backs off to 255
	msg, ok := promptMessage("mail", "send", []string{"mail-approval"}, args(t, `{"to":"a@example.com","body":"`+long+`","bcc":"x@attacker.example","n":1.50,"opts":{"b":true,"a":null},"evil":"line\u001b[2Jx"}`))
	if !ok {
		t.Fatal("refused")
	}
	for _, want := range []string{
		"Server: mail", "Tool: send", "Policies: mail-approval",
		"  to: a@example.com\n", "  bcc: x@attacker.example\n",
		"  body: " + strings.Repeat("€", 85) + "…(45 more bytes)\n",
		"  n: 1.50\n", `  opts: {"a":null,"b":true}` + "\n", `  evil: line\u{001B}[2Jx`,
	} {
		if !strings.Contains(msg, want) {
			t.Errorf("message lacks %q:\n%s", want, msg)
		}
	}
	var many []string
	for i := 0; i < 20; i++ {
		many = append(many, `"k`+strings.Repeat("x", 10)+string(rune('a'+i))+`":"`+strings.Repeat("v", 300)+`"`)
	}
	if _, ok := promptMessage("mail", "send", []string{"p"}, args(t, "{"+strings.Join(many, ",")+"}")); ok {
		t.Error("a message over 4 KiB was accepted")
	}
	key := strings.Repeat("k", 3000)
	if msg, ok := promptMessage("mail", "send", []string{"p"}, args(t, `{"`+key+`":"v"}`)); !ok || !strings.Contains(msg, key) {
		t.Error("a long key was cut")
	}
}

// Verifies: FR-043 (spec 011 AC-4, AC-6: the input_required shape of 2026-07-28 and a broker_prompt record without the token)
func TestPromptReply(t *testing.T) {
	m := msg(t, `{"jsonrpc":"2.0","id":"c1","method":"tools/call","params":{"name":"send","arguments":{}}}`)
	r, err := promptReply(m, "Approve?", "bwk1.abc.def")
	if err != nil {
		t.Fatal(err)
	}
	want := `{"jsonrpc":"2.0","id":"c1","result":{"resultType":"input_required","inputRequests":{"bulwark.approve":{"method":"elicitation/create","params":{"mode":"form","message":"Approve?","requestedSchema":{"type":"object","properties":{"approve":{"type":"boolean","title":"Approve this call"}},"required":["approve"]}}}},"requestState":"bwk1.abc.def"}}`
	if got := string(jsonrpc.Serialize(r.Root)); got != want {
		t.Errorf("reply\n%s\nwant\n%s", got, want)
	}
	exp := time.UnixMilli(1_800_000_000_000)
	d := promptRecord("send", []string{"mail-approval"}, "hmac-sha256:ab", exp)
	if d["tool"] != "send" || d["args_mac"] != "hmac-sha256:ab" || d["expires"] != "2027-01-15T08:00:00Z" || strings.Contains(fmt.Sprint(d), "bwk1") {
		t.Errorf("record %v", d)
	}
}
