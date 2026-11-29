package aggregate

import (
	"slices"
	"strings"
	"testing"
)

// Verifies: FR-041, T-23 (spec 009 AC-10: routing by the first "__" only, prefix stripped, unknown prefix refused)
func TestPrefixRouting(t *testing.T) {
	a := &lister{tools: []string{"read"}, per: 10}
	b := &lister{tools: []string{"a__read"}, per: 10}
	c := open(t, Options{Upstreams: []Upstream{fakeServer("a", a.handle), fakeServer("b", b.handle)}})
	text := func(m map[string]any) string {
		r, _ := m["result"].(map[string]any)
		if r == nil {
			t.Fatalf("no result: %v", m)
		}
		return r["content"].([]any)[0].(map[string]any)["text"].(string)
	}
	if m := c.call(req(`"x1"`, "tools/call", `"name":"a__read","arguments":{}`)); m["id"] != "x1" || text(m) != "from read" {
		t.Errorf("a__read: %v", m)
	}
	if m := c.call(req("2", "tools/call", `"name":"b__a__read","arguments":{}`)); text(m) != "from a__read" {
		t.Errorf("b__a__read: %v", m)
	}
	if m := c.call(req("3", "prompts/get", `"name":"b__p"`)); text(m) != "from p" {
		t.Errorf("prompts/get: %v", m)
	}
	for _, name := range []string{"zz__read", "read", "a__", "__read"} {
		m := c.call(req("4", "tools/call", `"name":"`+name+`","arguments":{}`))
		e, _ := m["error"].(map[string]any)
		if e == nil || e["code"] != float64(-32602) || e["message"] != "Unknown tool: "+name {
			t.Errorf("%s: %v", name, m)
		}
	}
	if m := c.call(req("5", "prompts/get", `"name":"zz__p"`)); m["error"].(map[string]any)["message"] != "Unknown prompt: zz__p" {
		t.Errorf("unknown prompt: %v", m)
	}
	c.close()
	if got := strings.Join(a.calls, ";"); got != "tools/call read" {
		t.Errorf("a received %q", got)
	}
	if got := strings.Join(b.calls, ";"); got != "tools/call a__read;prompts/get p" {
		t.Errorf("b received %q", got)
	}
}

// Verifies: FR-041 (spec 009 AC-13: every 2026-07-28 client message has one routing, and nothing is broadcast)
func TestMethodTable(t *testing.T) {
	// schema.ts 2026-07-28: ClientRequest and ClientNotification.
	clientRequests := []string{"server/discover", "completion/complete", "prompts/get", "prompts/list", "resources/list",
		"resources/templates/list", "resources/read", "subscriptions/listen", "tools/call", "tools/list"}
	want := map[string]route{
		"server/discover": self, "subscriptions/listen": self,
		"tools/list": merge, "prompts/list": merge, "resources/list": merge, "resources/templates/list": merge,
		"tools/call": prefix, "prompts/get": prefix, "resources/read": byURI, "completion/complete": byRef,
	}
	for _, m := range clientRequests {
		if routes[m] != want[m] || routes[m] == refuse {
			t.Errorf("%s: route %v, want %v", m, routes[m], want[m])
		}
	}
	for m := range routes {
		if !slices.Contains(clientRequests, m) {
			t.Errorf("%s is routed but is not a 2026-07-28 client request", m)
		}
	}
	for _, removed := range []string{"resources/subscribe", "resources/unsubscribe", "logging/setLevel", "ping", "initialize", "roots/list"} {
		if routes[removed] != refuse {
			t.Errorf("%s must be refused", removed)
		}
	}
	// Refused methods get -32601 with an audit record, and reach no server.
	a := &lister{tools: []string{"x"}, per: 10}
	res, rec := session(t, Options{Upstreams: []Upstream{fakeServer("a", a.handle)}}, []string{req("1", "resources/subscribe", `"uri":"file:///x"`), req("2", "ping", "")}, 2)
	for _, m := range res {
		if e, _ := m["error"].(map[string]any); e == nil || e["code"] != float64(-32601) {
			t.Errorf("refused method: %v", m)
		}
	}
	if len(a.calls) != 0 || strings.Count(strings.Join(rec.events(), ","), "route_refused") != 2 {
		t.Errorf("server got %v; events %v", a.calls, rec.events())
	}
}
