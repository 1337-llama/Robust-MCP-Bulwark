package pipeline

import (
	"context"
	"os"
	"path/filepath"
	"reflect"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/1337-llama/robust-mcp-bulwark/internal/jsonrpc"
	"github.com/1337-llama/robust-mcp-bulwark/internal/policy"
	"github.com/1337-llama/robust-mcp-bulwark/internal/registry"
	"github.com/1337-llama/robust-mcp-bulwark/internal/taint"
)

type taintEvent struct {
	event  string
	detail map[string]any
}

func newTaint(set *taint.Set, l taint.Labels) (*Taint, *[]taintEvent, *[]string) {
	var events []taintEvent
	var warnings []string
	return &Taint{Set: set, Labels: l, Max: 4,
		Event: func(e string, id *jsonrpc.Value, d map[string]any) { events = append(events, taintEvent{e, d}) },
		Warn:  func(s string) { warnings = append(warnings, s) }}, &events, &warnings
}

var taintLabels = taint.Labels{
	Tools:     map[string][]string{"read_note": {taint.PrivateSource}, "send": {taint.EgressSink}, "fetch": {taint.UntrustedSource}},
	Resources: map[string][]string{"notes://private/**": {taint.PrivateSource}},
}

// call runs one request through the interceptor; id is its JSON-RPC id.
func taintCall(t *testing.T, x *Taint, mode string, id int, method, params string) Result {
	m := msg(t, `{"jsonrpc":"2.0","id":`+strconv.Itoa(id)+`,"method":"`+method+`","params":`+params+`}`)
	return Chain{x}.Run(context.Background(), m, ClientToServer, &Session{Mode: mode, Revision: "2026-07-28", Method: method})
}

func taintReply(t *testing.T, x *Taint, id int, method, body string) Result {
	m := msg(t, `{"jsonrpc":"2.0","id":`+strconv.Itoa(id)+`,`+body+`}`)
	return Chain{x}.Run(context.Background(), m, ServerToClient, &Session{Mode: "warn", Revision: "2026-07-28", Method: method})
}

// Verifies: FR-042 (spec 010 AC-4, AC-5: every forwarded response kind adds its item's labels, with a taint record)
func TestTaintGrowth(t *testing.T) {
	for name, body := range map[string]string{
		"result":         `"result":{"content":[]}`,
		"isError":        `"result":{"content":[],"isError":true}`,
		"error":          `"error":{"code":-32603,"message":"x"}`,
		"input_required": `"result":{"resultType":"input_required","inputRequests":{},"requestState":"s"}`,
	} {
		var set taint.Set
		x, events, _ := newTaint(&set, taintLabels)
		taintCall(t, x, "warn", 1, "tools/call", `{"name":"read_note","arguments":{}}`)
		if set.Has(taint.Private) {
			t.Fatalf("%s: the request alone must add nothing", name)
		}
		taintReply(t, x, 1, "tools/call", body)
		if !reflect.DeepEqual(set.Sorted(), []string{taint.Private}) {
			t.Errorf("%s: set %v", name, set.Sorted())
		}
		if len(*events) != 1 || (*events)[0].event != "taint" || (*events)[0].detail["label"] != taint.Private || (*events)[0].detail["item"] != "read_note" {
			t.Errorf("%s: events %+v", name, *events)
		}
		taintCall(t, x, "warn", 2, "tools/call", `{"name":"read_note","arguments":{}}`)
		taintReply(t, x, 2, "tools/call", body)
		if len(*events) != 1 {
			t.Errorf("%s: a label already held writes no second record", name)
		}
	}
}

// Verifies: FR-042 (spec 010 AC-4: unlabeled items count as untrusted; resources by URI; prompts by name)
func TestTaintItems(t *testing.T) {
	var set taint.Set
	x, _, warnings := newTaint(&set, taintLabels)
	taintCall(t, x, "warn", 1, "resources/read", `{"uri":"notes://private/2026/q3.md"}`)
	taintReply(t, x, 1, "resources/read", `"result":{"contents":[]}`)
	taintCall(t, x, "warn", 2, "prompts/get", `{"name":"anything"}`)
	taintReply(t, x, 2, "prompts/get", `"result":{"messages":[]}`)
	if !reflect.DeepEqual(set.Sorted(), []string{taint.Private, taint.Untrusted}) {
		t.Errorf("set %v", set.Sorted())
	}
	if len(*warnings) != 0 {
		t.Errorf("a matched URI must not warn: %v", *warnings)
	}
}

// Verifies: FR-042 (spec 010 AC-2: a URI no pattern matches is recorded and warned once)
func TestTaintUnmatchedURI(t *testing.T) {
	var set taint.Set
	x, events, warnings := newTaint(&set, taintLabels)
	for i := 1; i <= 2; i++ {
		taintCall(t, x, "warn", i, "resources/read", `{"uri":"notes://public/2026/x.md"}`)
	}
	if len(*warnings) != 1 || !strings.Contains((*warnings)[0], "notes://public/2026/x.md") {
		t.Errorf("warnings %v", *warnings)
	}
	n := 0
	for _, e := range *events {
		if e.event == "taint.unmatched_uri" {
			n++
		}
	}
	if n != 2 {
		t.Errorf("one taint.unmatched_uri record per read, got %d", n)
	}
}

// Verifies: FR-042 (spec 010 AC-4: Bulwark's own errors and unknown responses; the pending map is bounded)
func TestTaintPending(t *testing.T) {
	var set taint.Set
	x, _, _ := newTaint(&set, taintLabels)
	taintReply(t, x, 9, "tools/call", `"result":{"content":[]}`) // no entry: fail safe
	if !set.Has(taint.Untrusted) || !set.Has(taint.Private) {
		t.Error("a response with no pending entry must add private and untrusted")
	}
	var set2 taint.Set
	x2, _, _ := newTaint(&set2, taintLabels)
	for i := 1; i <= 10; i++ { // never answered (cancelled): Max bounds the map
		taintCall(t, x2, "warn", i, "tools/call", `{"name":"read_note","arguments":{}}`)
	}
	if len(x2.pending) > x2.Max {
		t.Errorf("pending holds %d entries, Max %d", len(x2.pending), x2.Max)
	}
	taintReply(t, x2, 1, "tools/list", `"result":{"tools":[]}`) // not a tracked method
	if len(set2.Sorted()) != 0 {
		t.Error("only tools/call, prompts/get and resources/read responses add taint")
	}
}

// Verifies: FR-042 (spec 010 AC-6, AC-7: the trifecta blocks sinks in enforce, records in warn and learn, per method)
func TestTaintCheck(t *testing.T) {
	for _, mode := range []string{"enforce", "warn", "learn"} {
		var set taint.Set
		x, _, _ := newTaint(&set, taintLabels)
		if r := taintCall(t, x, mode, 1, "tools/call", `{"name":"send","arguments":{}}`); r.Verdict != Forward || len(r.Controls) != 0 {
			t.Fatalf("%s: an untainted session sends freely: %+v", mode, r)
		}
		set.Add(taint.Private)
		if r := taintCall(t, x, mode, 2, "tools/call", `{"name":"send","arguments":{}}`); r.Verdict != Forward {
			t.Fatalf("%s: private alone doesn't block", mode)
		}
		set.Add(taint.Untrusted)
		for _, c := range []struct{ method, params, want string }{
			{"tools/call", `{"name":"send","arguments":{}}`, `Blocked by MCP Bulwark (taint:trifecta). The call was not sent to the server.`},
			{"tools/call", `{"name":"unlabeled","arguments":{},"inputResponses":{},"requestState":"s"}`, `Blocked by MCP Bulwark (taint:trifecta)`}, // an MRTR retry, unlabeled
			{"prompts/get", `{"name":"p"}`, `{"code":-32011,"message":"Blocked by MCP Bulwark (taint:trifecta)"}`},
			{"resources/read", `{"uri":"mail://outbox/x"}`, `{"code":-32011,"message":"Blocked by MCP Bulwark (taint:trifecta)"}`},
		} {
			r := taintCall(t, x, mode, 3, c.method, c.params)
			if !reflect.DeepEqual(r.Controls, []string{"taint:trifecta"}) {
				t.Errorf("%s %s: controls %v", mode, c.method, r.Controls)
			}
			if mode == "enforce" && (r.Verdict != Block || !strings.Contains(string(jsonrpc.Serialize(r.Msg.Root)), c.want)) {
				t.Errorf("enforce %s: %+v", c.method, r)
			}
			if mode != "enforce" && r.Verdict != Forward {
				t.Errorf("%s %s must forward", mode, c.method)
			}
		}
		if r := taintCall(t, x, mode, 4, "tools/call", `{"name":"read_note","arguments":{}}`); r.Verdict != Forward || len(r.Controls) != 0 {
			t.Errorf("%s: a non-sink still works: %+v", mode, r)
		}
	}
}

// Verifies: FR-042 (spec 010 AC-4: a call Bulwark blocked adds nothing on its response path)
func TestTaintBlockedCall(t *testing.T) {
	var set taint.Set
	set.Add(taint.Private)
	set.Add(taint.Untrusted)
	x, _, _ := newTaint(&set, taint.Labels{Tools: map[string][]string{"send": {taint.EgressSink, taint.UntrustedSource}}})
	taintCall(t, x, "enforce", 1, "tools/call", `{"name":"send","arguments":{}}`)
	if _, ok := x.pending[`1`]; ok {
		t.Error("a blocked call must leave no pending entry")
	}
}

// Verifies: FR-042 (spec 010 AC-3, AC-8: one set across two servers; a sink checked after the untrusted response is delivered is blocked; run under -race)
func TestTaintAcrossServers(t *testing.T) {
	var set taint.Set
	notes, _, _ := newTaint(&set, taint.Labels{Tools: map[string][]string{"read_note": {taint.PrivateSource}}})
	web, _, _ := newTaint(&set, taint.Labels{}) // unlabeled: untrusted and a sink
	mail, _, _ := newTaint(&set, taint.Labels{Tools: map[string][]string{"send": {taint.EgressSink}}})
	notes.Max, web.Max, mail.Max = 1000, 1000, 1000
	var wg sync.WaitGroup
	for i := 1; i <= 50; i++ {
		wg.Add(3)
		go func() {
			defer wg.Done()
			taintCall(t, mail, "enforce", 1000+i, "tools/call", `{"name":"send","arguments":{}}`)
		}()
		go func() {
			defer wg.Done()
			taintCall(t, notes, "enforce", i, "tools/call", `{"name":"read_note","arguments":{}}`)
			taintReply(t, notes, i, "tools/call", `"result":{"content":[]}`)
		}()
		go func() {
			defer wg.Done()
			taintCall(t, web, "enforce", i, "tools/call", `{"name":"fetch","arguments":{}}`)
			taintReply(t, web, i, "tools/call", `"result":{"content":[]}`)
		}()
	}
	wg.Wait()
	// Every sink call checked after both responses were delivered is blocked,
	// while more responses keep arriving on the other servers.
	var blocked sync.WaitGroup
	for i := 1; i <= 50; i++ {
		blocked.Add(2)
		go func() {
			defer blocked.Done()
			if r := taintCall(t, mail, "enforce", 2000+i, "tools/call", `{"name":"send","arguments":{}}`); r.Verdict != Block {
				t.Errorf("send %d after the trifecta was forwarded: %+v", i, r)
			}
		}()
		go func() {
			defer blocked.Done()
			taintCall(t, web, "enforce", 100+i, "tools/call", `{"name":"fetch","arguments":{}}`)
			taintReply(t, web, 100+i, "tools/call", `"result":{"content":[]}`)
		}()
	}
	blocked.Wait()
}

// Verifies: FR-042 (spec 010 AC-10: with no labels nothing is a private source, so taint never blocks or warns)
func TestTaintNoLabels(t *testing.T) {
	var set taint.Set
	x, _, warnings := newTaint(&set, taint.Labels{})
	for i := 1; i <= 3; i++ {
		for _, c := range [][2]string{{"tools/call", `{"name":"t","arguments":{}}`}, {"prompts/get", `{"name":"p"}`}, {"resources/read", `{"uri":"file:///x"}`}} {
			if r := taintCall(t, x, "enforce", i, c[0], c[1]); r.Verdict != Forward || len(r.Controls) != 0 {
				t.Fatalf("%s blocked without labels: %+v", c[0], r)
			}
			taintReply(t, x, i, c[0], `"result":{}`)
		}
	}
	if set.Has(taint.Private) || len(*warnings) != 0 {
		t.Errorf("set %v, warnings %v", set.Sorted(), *warnings)
	}
}

// Verifies: FR-042 (spec 010 AC-2: an ambiguous URI keeps the unlabeled default, so it stays a sink, and is recorded)
func TestTaintAmbiguousURI(t *testing.T) {
	var set taint.Set
	set.Add(taint.Private)
	set.Add(taint.Untrusted)
	x, events, _ := newTaint(&set, taint.Labels{Resources: map[string][]string{"mail://inbox/**": {taint.PrivateSource}}})
	if r := taintCall(t, x, "enforce", 1, "resources/read", `{"uri":"mail://outbox/./canary-plain-l09"}`); r.Verdict != Block {
		t.Errorf("an ambiguous URI must stay an egress sink: %+v", r)
	}
	if len(*events) != 1 || (*events)[0].event != "taint.ambiguous_uri" {
		t.Errorf("events %+v", *events)
	}
}

// Verifies: FR-042 (spec 010 AC-9: the policy sees the live taint set and the tool's effective labels)
func TestTaintPolicyInput(t *testing.T) {
	d := t.TempDir()
	os.WriteFile(filepath.Join(d, "p.rego"), []byte(`package bulwark.authz
deny contains "no-sink-after-untrusted" if { "untrusted" in input.session.taint; "egress_sink" in input.tool.labels }
`), 0o600)
	e, err := policy.Load([]string{d}, true, 0)
	if err != nil {
		t.Fatal(err)
	}
	var set taint.Set
	store := registry.Store{Path: filepath.Join(t.TempDir(), "pins.json")}
	store.Update(func(f *registry.File) error {
		for _, n := range []string{"send", "read_note"} {
			registry.Approve(f, n, "x", map[string]any{"name": n}, nil, time.Unix(0, 0))
		}
		return nil
	})
	p := &Policy{Engine: e, Store: store, ServerID: "mail", Taint: &set,
		Labels: taint.Labels{Tools: map[string][]string{"read_note": {taint.PrivateSource}}}}
	call := func(name string) Result {
		return Chain{p}.Run(context.Background(), msg(t, `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"`+name+`","arguments":{}}}`),
			ClientToServer, &Session{Mode: "enforce", Revision: "2026-07-28"})
	}
	if r := call("send"); r.Verdict != Forward {
		t.Fatalf("no taint yet: %+v", r)
	}
	set.Add(taint.Untrusted)
	if r := call("send"); r.Verdict != Block || !reflect.DeepEqual(r.Controls, []string{"policy:no-sink-after-untrusted"}) {
		t.Errorf("an unlabeled tool is a sink once untrusted is set: %+v", r)
	}
	if r := call("read_note"); r.Verdict != Forward {
		t.Errorf("a labeled non-sink still runs: %+v", r)
	}
}
