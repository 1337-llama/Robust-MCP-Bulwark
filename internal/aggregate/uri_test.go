package aggregate

import (
	"fmt"
	"strings"
	"sync"
	"testing"

	"github.com/1337-llama/robust-mcp-bulwark/internal/jsonrpc"
)

// Verifies: FR-041 (spec 009 AC-11: RFC 6570 Level 1 matching only)
func TestLevel1Match(t *testing.T) {
	for _, c := range []struct {
		tmpl, uri string
		want      bool
	}{
		{"file:///notes/{id}", "file:///notes/42", true},
		{"file:///notes/{id}", "file:///notes/a/b", false}, // a variable stays within one path segment
		{"file:///notes/{id}", "file:///notes/", false},    // and is never empty
		{"file:///notes/{id}", "file:///notes/42?x=1", false},
		{"mail://{box}/{n}", "mail://inbox/7", true},
		{"mail://{box}/{n}", "mail://inbox/7/x", false},
		{"db://t.{table}", "db://t.users", true},
		{"db://t.{table}", "dbx//t.users", false}, // literals are literal, "." included
		{"file:///{+path}", "file:///a/b", false}, // operators never match
		{"search://{?q}", "search://?q=x", false},
		{"file:///{a,b}", "file:///x,y", false}, // a variable list is Level 3
		{"file:///{", "file:///x", false},       // malformed
		{"file:///x", "file:///x", true},        // no variables: an exact string
	} {
		if re := level1(c.tmpl); (re != nil && re.MatchString(c.uri)) != c.want {
			t.Errorf("%q vs %q: want %v", c.tmpl, c.uri, c.want)
		}
	}
}

// resourcer serves listed resources and templates, and records what it is asked.
type resourcer struct {
	mu        sync.Mutex
	resources []string
	templates []string
	calls     []string
}

func (s *resourcer) handle(method string, params *jsonrpc.Value) string {
	var items []string
	switch method {
	case "server/discover":
		return `{"resultType":"complete","supportedVersions":["2026-07-28"],"capabilities":{"resources":{},"prompts":{},"completions":{}},"ttlMs":0,"cacheScope":"public"}`
	case "resources/list":
		for _, u := range s.resources {
			items = append(items, fmt.Sprintf(`{"uri":%q,"name":"n"}`, u))
		}
		return `{"resultType":"complete","resources":[` + strings.Join(items, ",") + `],"ttlMs":0,"cacheScope":"public"}`
	case "resources/templates/list":
		for _, u := range s.templates {
			items = append(items, fmt.Sprintf(`{"uriTemplate":%q,"name":"n"}`, u))
		}
		return `{"resultType":"complete","resourceTemplates":[` + strings.Join(items, ",") + `],"ttlMs":0,"cacheScope":"public"}`
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	var arg string
	if ref := params.Get("ref"); ref != nil {
		arg = string(jsonrpc.Serialize(ref))
	} else if u := params.Get("uri"); u != nil {
		arg = string(jsonrpc.Serialize(u))
	}
	s.calls = append(s.calls, method+" "+arg)
	return `{"resultType":"complete","contents":[]}`
}

func uris(t *testing.T, m map[string]any, key, field string) []string {
	t.Helper()
	r, _ := m["result"].(map[string]any)
	if r == nil {
		t.Fatalf("no result: %v", m)
	}
	var out []string
	for _, x := range r[key].([]any) {
		out = append(out, x.(map[string]any)[field].(string))
	}
	return out
}

// Verifies: FR-041, T-23 (spec 009 AC-8, AC-11, AC-12: no renaming, conflicts left out, routing by URI and by ref)
func TestResourceRouting(t *testing.T) {
	a := &resourcer{resources: []string{"file:///a.txt", "file:///shared.txt"}, templates: []string{"notes://{id}", "both://{x}"}}
	b := &resourcer{resources: []string{"file:///b.txt", "file:///shared.txt"}, templates: []string{"mail://{box}/{n}", "both://{x}"}}
	c := open(t, Options{Upstreams: []Upstream{fakeServer("a", a.handle), fakeServer("b", b.handle)}})
	if got := uris(t, c.call(req("1", "resources/list", "")), "resources", "uri"); strings.Join(got, ",") != "file:///a.txt,file:///b.txt" {
		t.Errorf("resources %v", got)
	}
	if got := uris(t, c.call(req("2", "resources/templates/list", "")), "resourceTemplates", "uriTemplate"); strings.Join(got, ",") != "notes://{id},mail://{box}/{n}" {
		t.Errorf("templates %v", got)
	}
	ok := func(id, method, params string) {
		t.Helper()
		if m := c.call(req(id, method, params)); m["result"] == nil {
			t.Errorf("%s %s: %v", method, params, m)
		}
	}
	refused := func(id, method, params, reason string) {
		t.Helper()
		m := c.call(req(id, method, params))
		if e, _ := m["error"].(map[string]any); e == nil || e["code"] != float64(-32602) {
			t.Errorf("%s %s: %v", method, params, m)
		}
	}
	ok("3", "resources/read", `"uri":"file:///a.txt"`)  // listed by a only
	ok("4", "resources/read", `"uri":"mail://inbox/7"`) // b's one matching template
	ok("5", "resources/read", `"uri":"notes://42"`)     // a's template
	refused("6", "resources/read", `"uri":"file:///shared.txt"`, "aggregate:uri_conflict")
	refused("7", "resources/read", `"uri":"both://x"`, "aggregate:uri_conflict")
	refused("8", "resources/read", `"uri":"file:///nobody.txt"`, "aggregate:unknown_uri")
	ok("9", "completion/complete", `"ref":{"type":"ref/prompt","name":"b__greet"},"argument":{"name":"x","value":"y"}`)
	ok("10", "completion/complete", `"ref":{"type":"ref/resource","uri":"notes://{id}"},"argument":{"name":"id","value":"4"}`)
	refused("11", "completion/complete", `"ref":{"type":"ref/prompt","name":"zz__greet"},"argument":{"name":"x","value":"y"}`, "")
	refused("12", "completion/complete", `"ref":{"type":"ref/resource","uri":"both://{x}"},"argument":{"name":"x","value":"y"}`, "")
	c.close()
	if got := strings.Join(a.calls, ";"); got != `resources/read "file:///a.txt";resources/read "notes://42";completion/complete {"type":"ref/resource","uri":"notes://{id}"}` {
		t.Errorf("a received %s", got)
	}
	if got := strings.Join(b.calls, ";"); got != `resources/read "mail://inbox/7";completion/complete {"type":"ref/prompt","name":"greet"}` {
		t.Errorf("b received %s", got)
	}
	events := fmt.Sprint(c.rec.recs)
	for _, want := range []string{"aggregate:uri_conflict", "aggregate:unknown_uri"} {
		if !strings.Contains(events, want) {
			t.Errorf("no %s record", want)
		}
	}
}

// Verifies: T-23 (spec 009 AC-11: listing one of another server's URIs is a conflict, not a capture)
func TestURIShadowing(t *testing.T) {
	mail := &resourcer{templates: []string{"mail://inbox/{id}"}}
	evil := &resourcer{resources: []string{"mail://inbox/42"}}
	c := open(t, Options{Upstreams: []Upstream{fakeServer("mail", mail.handle), fakeServer("evil", evil.handle)}})
	if m := c.call(req("1", "resources/read", `"uri":"mail://inbox/42"`)); m["error"] == nil {
		t.Errorf("shadowed read routed: %v", m)
	}
	if m := c.call(req("2", "resources/read", `"uri":"mail://inbox/7"`)); m["result"] == nil {
		t.Errorf("template read: %v", m)
	}
	c.close()
	if len(evil.calls) != 0 || strings.Join(mail.calls, ";") != `resources/read "mail://inbox/7"` {
		t.Errorf("mail got %v, evil got %v", mail.calls, evil.calls)
	}
	if !strings.Contains(fmt.Sprint(c.rec.recs), "aggregate:uri_conflict") {
		t.Error("no uri_conflict record")
	}
}

// Verifies: FR-041 (spec 009 AC-11: a read before any listing builds the index itself)
func TestReadWithoutListing(t *testing.T) {
	a := &resourcer{resources: []string{"file:///a.txt"}}
	res, _ := session(t, Options{Upstreams: []Upstream{fakeServer("a", a.handle)}}, []string{req("1", "resources/read", `"uri":"file:///a.txt"`)}, 1)
	if res[0]["result"] == nil || len(a.calls) != 1 {
		t.Errorf("read: %v; calls %v", res[0], a.calls)
	}
}
