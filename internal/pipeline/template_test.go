package pipeline

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/1337-llama/robust-mcp-bulwark/internal/jsonrpc"
	"github.com/1337-llama/robust-mcp-bulwark/internal/registry"
)

func templates(ts ...string) string {
	var items []string
	for _, t := range ts {
		items = append(items, `{"uriTemplate":"`+t+`","name":"`+t+`","description":"Notes"}`)
	}
	return `{"jsonrpc":"2.0","id":1,"result":{"resourceTemplates":[` + strings.Join(items, ",") + `]}}`
}

func read(uri string) string {
	return `{"jsonrpc":"2.0","id":3,"method":"resources/read","params":{"uri":"` + uri + `"}}`
}

func readAt(t *testing.T, p *Pins, rev, uri string) Result {
	t.Helper()
	s := &Session{Mode: "enforce", Revision: rev}
	return Chain{p}.Run(context.Background(), msg(t, read(uri)), ClientToServer, s)
}

// Verifies: FR-048 (spec 014 AC-6: hidden templates leave the listing; a read
// a hidden template claims is refused with -32602 and data.uri under
// 2026-07-28 and -32002 under 2025-11-25, unless a visible template matches it
// exactly at Level 1 or resources/list returned it; a hidden template beyond
// Level 1 claims by prefix; a visible one beyond Level 1 grants nothing; a URI
// no listing covers is forwarded)
func TestTemplatePins(t *testing.T) {
	p, _ := newPins(t)
	p.MaxAge, p.MinAge = time.Hour, time.Hour
	runKind(t, p, "learn", "resources/templates/list", templates("notes://{id}", "files://{+path}"), ServerToClient)
	r, s := runKind(t, p, "enforce", "resources/templates/list", templates("notes://{id}", "files://{+path}", "notes://{id}/raw", "docs://{+path}"), ServerToClient)
	got := []string{}
	for _, e := range r.Msg.Root.Get("result").Get("resourceTemplates").Elems {
		got = append(got, e.Get("uriTemplate").Str)
	}
	if r.Verdict != Modify || strings.Join(got, " ") != "notes://{id} files://{+path}" || strings.Join(r.Controls, ",") != "pin:unapproved" || s.Detail["kind"] != "resource_template" {
		t.Fatalf("listing: %v %v %v %v", r.Verdict, got, r.Controls, s.Detail)
	}
	r = readAt(t, p, "2026-07-28", "notes://1/raw")
	if r.Verdict != Block || string(jsonrpc.Serialize(r.Msg.Root)) != `{"jsonrpc":"2.0","id":3,"error":{"code":-32602,"message":"Resource not found","data":{"uri":"notes://1/raw"}}}` || strings.Join(r.Controls, ",") != "pin:unapproved" {
		t.Fatalf("hidden template, 2026-07-28: %v %s %v", r.Verdict, jsonrpc.Serialize(r.Msg.Root), r.Controls)
	}
	if r := readAt(t, p, "2025-11-25", "notes://1/raw"); r.Verdict != Block || !strings.Contains(string(jsonrpc.Serialize(r.Msg.Root)), `"code":-32002`) {
		t.Fatalf("hidden template, 2025-11-25: %s", jsonrpc.Serialize(r.Msg.Root))
	}
	for uri, want := range map[string]Verdict{
		"notes://1":       Forward, // a visible Level 1 template
		"docs://a/b":      Block,   // a hidden template beyond Level 1: prefix
		"files://raw":     Forward, // files://{+path} is visible, and no hidden template claims it
		"other://1/raw":   Forward, // no listing covers it
		"docs://":         Block,
		"notes://1/raw/x": Forward, // notes://{id}/raw is Level 1: one segment per variable
	} {
		if r := readAt(t, p, "2026-07-28", uri); r.Verdict != want {
			t.Errorf("%s: %v, want %v", uri, r.Verdict, want)
		}
	}

	// A visible template beyond Level 1 never grants the exception.
	q, _ := newPins(t)
	q.MaxAge, q.MinAge = time.Hour, time.Hour
	runKind(t, q, "learn", "resources/templates/list", templates("notes://{+path}"), ServerToClient)
	runKind(t, q, "enforce", "resources/templates/list", templates("notes://{+path}", "notes://{id}/raw"), ServerToClient)
	if r := readAt(t, q, "2026-07-28", "notes://1/raw"); r.Verdict != Block {
		t.Error("a visible Level 2 template must not allow what a hidden one claims")
	}
	// A resource the latest resources/list returned is allowed.
	Chain{q}.Run(context.Background(), msg(t, `{"jsonrpc":"2.0","id":4,"method":"resources/list"}`), ClientToServer, &Session{Mode: "enforce", Method: "resources/list"})
	runKind(t, q, "enforce", "resources/list", `{"jsonrpc":"2.0","id":4,"result":{"resources":[{"uri":"notes://1/raw","name":"n"}]}}`, ServerToClient)
	if r := readAt(t, q, "2026-07-28", "notes://1/raw"); r.Verdict != Forward {
		t.Error("a listed resource is allowed")
	}
	if r := readAt(t, q, "2026-07-28", "notes://2/raw"); r.Verdict != Block {
		t.Error("only the listed URI")
	}
	// warn forwards.
	if r := (Chain{q}).Run(context.Background(), msg(t, read("notes://2/raw")), ClientToServer, &Session{Mode: "warn", Revision: "2026-07-28"}); r.Verdict != Forward {
		t.Error("warn never refuses")
	}
}

// noTemplates answers the gateway's own resources/templates/list with -32601.
type noTemplates struct{ promptServer }

func (g *noTemplates) Request(_ context.Context, method string, _ *jsonrpc.Value) (*jsonrpc.Message, error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.got = append(g.got, method)
	return jsonrpc.Parse([]byte(`{"jsonrpc":"2.0","id":"bulwark-1","error":{"code":-32601,"message":"Method not found"}}`), 8)
}

// Verifies: FR-048 (spec 014 AC-6: a server with the resources capability but
// no resources/templates/list has no templates, so an uncovered read is
// forwarded, not refused as pin:recheck_failed)
func TestTemplateRecheckMethodNotFound(t *testing.T) {
	p, _ := newPins(t)
	p.MaxAge, p.MinAge = time.Hour, time.Hour
	runKind(t, p, "enforce", "initialize", `{"jsonrpc":"2.0","id":0,"result":{"protocolVersion":"2025-11-25","capabilities":{"resources":{}}}}`, ServerToClient)
	srv := &noTemplates{}
	p.Attach(srv)
	p.MarkStaleFor("notifications/resources/list_changed")
	if r := readAt(t, p, "2025-11-25", "notes://1"); r.Verdict != Forward || len(r.Controls) != 0 || strings.Join(srv.got, ",") != "resources/templates/list" {
		t.Fatalf("read: %v %v %v", r.Verdict, r.Controls, srv.got)
	}
}

// Verifies: FR-048 (spec 014 AC-7, AC-8: the template view goes stale only on
// notifications/resources/list_changed, and a read re-checks it first; an
// approval that reveals a hidden template sends notifications/resources/list_changed)
func TestTemplateView(t *testing.T) {
	p, _ := newPins(t)
	p.MaxAge, p.MinAge = time.Hour, time.Hour
	runKind(t, p, "learn", "resources/templates/list", templates("notes://{id}"), ServerToClient)
	runKind(t, p, "enforce", "initialize", `{"jsonrpc":"2.0","id":0,"result":{"protocolVersion":"2025-11-25","capabilities":{"resources":{"listChanged":true}}}}`, ServerToClient)
	runKind(t, p, "enforce", "resources/templates/list", templates("notes://{id}"), ServerToClient)
	listing := templates("notes://{id}", "notes://{id}/raw")
	srv := &promptServer{result: strings.TrimSuffix(strings.TrimPrefix(listing, `{"jsonrpc":"2.0","id":1,"result":`), "}")}
	p.Attach(srv)
	p.MarkStaleFor("notifications/prompts/list_changed")
	if r := readAt(t, p, "2025-11-25", "notes://1/raw"); r.Verdict != Forward || len(srv.got) != 0 {
		t.Fatalf("a prompts list_changed must not re-check templates: %v %v", r.Verdict, srv.got)
	}
	p.MarkStaleFor("notifications/resources/list_changed")
	if r := readAt(t, p, "2025-11-25", "notes://1/raw"); r.Verdict != Block || strings.Join(r.Controls, ",") != "pin:unapproved" || strings.Join(srv.got, ",") != "resources/templates/list" {
		t.Fatalf("re-check on its own list_changed: %v %v %v", r.Verdict, r.Controls, srv.got)
	}

	p.mode, p.revision = "enforce", "2025-11-25"
	v, _ := jsonrpc.ParseValue([]byte(srv.result), 16)
	fp := registry.Whole(v.Get("resourceTemplates").Elems[1])
	p.Store.Update(func(f *registry.File) error {
		f.ResourceTemplates["notes://{id}/raw"] = &registry.Pin{Fingerprint: fp, Status: "approved"}
		return nil
	})
	if lines := p.revealed(); len(lines) != 1 || string(lines[0]) != `{"jsonrpc":"2.0","method":"notifications/resources/list_changed"}` {
		t.Fatalf("revealed: %q", lines)
	}
}
