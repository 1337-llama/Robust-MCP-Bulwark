package aggregate

import (
	"fmt"
	"strconv"
	"strings"
	"sync"
	"testing"

	"github.com/1337-llama/robust-mcp-bulwark/internal/jsonrpc"
)

const okDiscover = `{"resultType":"complete","supportedVersions":["2026-07-28"],"capabilities":{"tools":{},"prompts":{}},"ttlMs":0,"cacheScope":"public"}`

// lister serves server/discover, tools/list in pages of per, and prompts/list
// with prompts, and records every other request it receives.
type lister struct {
	mu    sync.Mutex
	tools []string
	per   int
	calls []string
}

func (l *lister) handle(method string, params *jsonrpc.Value) string {
	switch method {
	case "server/discover":
		return okDiscover
	case "tools/list", "prompts/list":
		start := 0
		if c := params.Get("cursor"); c != nil {
			start, _ = strconv.Atoi(c.Str)
		}
		end := min(start+l.per, len(l.tools))
		var items []string
		for _, n := range l.tools[start:end] {
			items = append(items, fmt.Sprintf(`{"name":%q,"description":"d","inputSchema":{"type":"object"}}`, n))
		}
		key := "tools"
		if method == "prompts/list" {
			key = "prompts"
		}
		next := ""
		if end < len(l.tools) {
			next = fmt.Sprintf(`,"nextCursor":"%d"`, end)
		}
		return `{"resultType":"complete","` + key + `":[` + strings.Join(items, ",") + `]` + next + `,"ttlMs":0,"cacheScope":"public"}`
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	name := ""
	if n := params.Get("name"); n != nil {
		name = n.Str
	}
	l.calls = append(l.calls, method+" "+name)
	return `{"resultType":"complete","content":[{"type":"text","text":"from ` + name + `"}],"isError":false}`
}

func names(n int, prefix string) []string {
	var s []string
	for i := range n {
		s = append(s, fmt.Sprintf("%s%03d", prefix, i))
	}
	return s
}

func req(id, method, params string) string {
	if params != "" {
		params += ","
	}
	return `{"jsonrpc":"2.0","id":` + id + `,"method":"` + method + `","params":{` + params + meta + `}}`
}

func listed(t *testing.T, m map[string]any, key string) ([]string, string) {
	t.Helper()
	r, _ := m["result"].(map[string]any)
	if r == nil {
		t.Fatalf("no result: %v", m)
	}
	var out []string
	for _, x := range r[key].([]any) {
		out = append(out, x.(map[string]any)["name"].(string))
	}
	next, _ := r["nextCursor"].(string)
	return out, next
}

// Verifies: FR-041 (spec 009 AC-6, AC-7, AC-9: merged, prefixed, paged listings with Bulwark's cursor)
func TestMergedListing(t *testing.T) {
	long := strings.Repeat("x", 128-len("b__")+1)
	a := &lister{tools: names(150, "t"), per: 60}
	b := &lister{tools: []string{"a__read", long, "", "ok"}, per: 60}
	c := open(t, Options{Upstreams: []Upstream{fakeServer("a", a.handle), fakeServer("b", b.handle)}})
	page1, next := listed(t, c.call(req("1", "tools/list", "")), "tools")
	if len(page1) != 100 || page1[0] != "a__t000" || next == "" {
		t.Fatalf("page 1: %d items, first %q, next %q", len(page1), page1[0], next)
	}
	page2, next2 := listed(t, c.call(req("2", "tools/list", `"cursor":"`+next+`"`)), "tools")
	want := append(names(150, "a__t")[100:], "b__a__read", "b__ok")
	if strings.Join(page2, ",") != strings.Join(want, ",") || next2 != "" {
		t.Errorf("page 2: %v next %q", page2, next2)
	}
	c.close()
	if !strings.Contains(fmt.Sprint(c.rec.recs), "aggregate:name_too_long") {
		t.Errorf("no aggregate:name_too_long record")
	}
	// Prompts are merged the same way.
	p := &lister{tools: []string{"summarize"}, per: 10}
	res, _ := session(t, Options{Upstreams: []Upstream{fakeServer("notes", p.handle)}}, []string{req("1", "prompts/list", "")}, 1)
	if got, _ := listed(t, res[0], "prompts"); strings.Join(got, ",") != "notes__summarize" {
		t.Errorf("prompts %v", got)
	}
}

// Verifies: FR-041 (spec 009 AC-6: unknown and evicted cursors get -32602; at most 16 snapshots)
func TestCursors(t *testing.T) {
	a := &lister{tools: names(150, "t"), per: 200}
	c := open(t, Options{Upstreams: []Upstream{fakeServer("a", a.handle)}})
	defer c.close()
	var cursors []string
	for i := range 17 {
		_, next := listed(t, c.call(req(strconv.Itoa(i), "tools/list", "")), "tools")
		cursors = append(cursors, next)
	}
	code := func(m map[string]any) any {
		if e, _ := m["error"].(map[string]any); e != nil {
			return e["code"]
		}
		return nil
	}
	if got := code(c.call(req("100", "tools/list", `"cursor":"`+cursors[0]+`"`))); got != float64(-32602) {
		t.Errorf("evicted cursor: %v", got)
	}
	if got := code(c.call(req("101", "tools/list", `"cursor":"bogus"`))); got != float64(-32602) {
		t.Errorf("bogus cursor: %v", got)
	}
	if got, _ := listed(t, c.call(req("102", "tools/list", `"cursor":"`+cursors[16]+`"`)), "tools"); len(got) != 50 {
		t.Errorf("latest cursor gave %d items", len(got))
	}
}

// Verifies: FR-041 (spec 009 AC-6: stored snapshots are also capped in bytes, oldest evicted first)
func TestSnapshotBytes(t *testing.T) {
	defer func(v int) { maxSnapshotBytes = v }(maxSnapshotBytes)
	maxSnapshotBytes = 150 * 80 // about one snapshot of 150 items
	a := &lister{tools: names(150, "t"), per: 200}
	c := open(t, Options{Upstreams: []Upstream{fakeServer("a", a.handle)}})
	defer c.close()
	_, first := listed(t, c.call(req("1", "tools/list", "")), "tools")
	_, second := listed(t, c.call(req("2", "tools/list", "")), "tools")
	if e, _ := c.call(req("3", "tools/list", `"cursor":"`+first+`"`))["error"].(map[string]any); e == nil || e["code"] != float64(-32602) {
		t.Errorf("the older snapshot must be evicted over the byte cap")
	}
	if got, _ := listed(t, c.call(req("4", "tools/list", `"cursor":"`+second+`"`)), "tools"); len(got) != 50 {
		t.Errorf("the newest snapshot is always kept: %d items", len(got))
	}
}
