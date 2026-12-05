package aggregate

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"slices"
	"strconv"
	"strings"
	"sync"

	"github.com/1337-llama/robust-mcp-bulwark/internal/audit"
	"github.com/1337-llama/robust-mcp-bulwark/internal/jsonrpc"
	"github.com/1337-llama/robust-mcp-bulwark/internal/uritmpl"
)

type route int

const (
	refuse route = iota // the zero value: a method not in the table is refused (AC-13)
	self                // answered by Bulwark
	merge               // every live server's listing, merged
	prefix              // one server, by the name's prefix
	byURI               // one server, by the URI rule (AC-11)
	byRef               // one server, by the completion ref (AC-12)
)

// routes covers every ClientRequest of the 2026-07-28 schema.ts. Nothing
// else is routed, so no client message is ever broadcast (AC-13).
var routes = map[string]route{
	"server/discover": self, "subscriptions/listen": self,
	"tools/list": merge, "prompts/list": merge, "resources/list": merge, "resources/templates/list": merge,
	"tools/call": prefix, "prompts/get": prefix,
	"resources/read":      byURI,
	"completion/complete": byRef,
}

const (
	codeInvalidParams = -32602
	maxSnapshots      = 16 // AC-6
	pageSize          = 100
	maxNameLen        = 128      // the 2026-07-28 tools page: names SHOULD be 1 to 128 characters
	maxUpstreamPages  = 100      // spec 003 AC-15c, per server
	maxUpstreamBytes  = 16 << 20 // spec 003 AC-15c, per server
)

// maxSnapshotBytes caps the memory of all stored snapshots together: one
// server's 16 MiB listing kept 16 times would otherwise hold 256 MiB.
var maxSnapshotBytes = 64 << 20

// with returns a copy of an object with some members replaced (in place) or
// added (at the end).
func with(v *jsonrpc.Value, repl map[string]*jsonrpc.Value) *jsonrpc.Value {
	out := &jsonrpc.Value{Kind: jsonrpc.Object}
	seen := map[string]bool{}
	if v != nil {
		for _, m := range v.Members {
			if r, ok := repl[m.Name]; ok {
				m.Value, seen[m.Name] = r, true
			}
			out.Members = append(out.Members, m)
		}
	}
	for name, r := range repl {
		if !seen[name] {
			out.Members = append(out.Members, jsonrpc.Member{Name: name, Value: r})
		}
	}
	return out
}

func str(s string) *jsonrpc.Value { return &jsonrpc.Value{Kind: jsonrpc.String, Str: s} }

func (r *router) byID(id string) *conn {
	for _, c := range r.upstream {
		if c.id == id {
			return c
		}
	}
	return nil
}

type flight struct {
	c      *conn
	up     string // the upstream id; "" until it is sent
	p      *pend
	cancel *jsonrpc.Message // a client cancel that came before up was set
}

// reserve registers a client request before it is routed, so that a cancel
// that arrives while it is being routed isn't lost, and refuses an id that is
// already in use (AC-14).
func (r *router) reserve(m *jsonrpc.Message) bool {
	ck := key(m.ID)
	r.flightMu.Lock()
	_, dup := r.flight[ck]
	if _, l := r.listens[ck]; l {
		dup = true
	}
	if !dup {
		r.flight[ck] = &flight{}
	}
	r.flightMu.Unlock()
	if dup {
		r.audit(audit.Record{Event: "route_refused", Direction: "c2s", Method: m.Method, JSONRPCID: jsonrpc.Serialize(m.ID), Reason: "Request id already in use"})
		r.toClient(jsonrpc.ErrorResponse(m.ID, jsonrpc.CodeInvalid, "Request id already in use", nil))
	}
	return !dup
}

// routed reserves a request, then routes it off the reader goroutine.
func (r *router) routed(m *jsonrpc.Message, route func(*jsonrpc.Message)) {
	if r.reserve(m) {
		go route(m)
	}
}

// unreserve forgets a reserved request that is refused before it is sent;
// it runs before the refusal goes out, so the client may reuse the id.
func (r *router) unreserve(id *jsonrpc.Value) {
	r.flightMu.Lock()
	defer r.flightMu.Unlock()
	if f := r.flight[key(id)]; f != nil && f.p == nil {
		delete(r.flight, key(id))
	}
}

// forward sends a reserved client request to one server with an id of the
// router's own; the response is mapped back to the client's id. Its
// progressToken goes to that server only, and one already in use is refused
// (AC-14).
func (r *router) forward(c *conn, m *jsonrpc.Message, params *jsonrpc.Value) {
	ck := key(m.ID)
	p := &pend{client: m.ID}
	if t := params.Get("_meta").Get("progressToken"); t != nil {
		p.token = key(t)
	}
	r.flightMu.Lock()
	f := r.flight[ck]
	if f == nil { // unreserved by a refusal of a reused id
		f = &flight{}
		r.flight[ck] = f
	}
	cancelled := f.cancel != nil
	_, dupToken := r.progress[p.token]
	dupToken = dupToken && p.token != ""
	if cancelled || dupToken {
		delete(r.flight, ck)
	} else {
		f.c, f.p = c, p
		if p.token != "" {
			r.progress[p.token] = c
		}
	}
	r.flightMu.Unlock()
	switch {
	case cancelled: // the client gave up before it was sent
		return
	case dupToken:
		r.refuse(m, jsonrpc.CodeInvalid, "progressToken already in use")
		return
	}
	id := c.add(p)
	line := jsonrpc.Serialize(with(m.Root, map[string]*jsonrpc.Value{"id": {Kind: jsonrpc.Number, Num: id}, "params": params}))
	if err := c.write(line); err != nil {
		c.take(id)
		r.done(p)
		r.toClient(jsonrpc.ErrorResponse(m.ID, jsonrpc.CodeInternal, "server "+c.id+" unavailable", nil))
		return
	}
	r.flightMu.Lock()
	f.up = id
	cm := f.cancel
	r.flightMu.Unlock()
	if cm != nil { // cancelled while it was being sent
		r.sendCancel(f, cm)
	}
}

// done forgets a client request that got its response or was cancelled.
func (r *router) done(p *pend) {
	r.flightMu.Lock()
	defer r.flightMu.Unlock()
	if f := r.flight[key(p.client)]; f != nil && f.p == p {
		delete(r.flight, key(p.client))
	}
	if p.token != "" {
		delete(r.progress, p.token)
	}
}

// cancel sends a client's notifications/cancelled only to the server holding
// that request, with the router's id for it; a late response is dropped (AC-14).
func (r *router) cancel(m *jsonrpc.Message) {
	params := m.Root.Get("params")
	rid := params.Get("requestId")
	r.flightMu.Lock()
	var f *flight
	var l *listen
	if rid != nil {
		f, l = r.flight[key(rid)], r.listens[key(rid)]
	}
	r.flightMu.Unlock()
	if l != nil {
		r.cancelListen(m, l)
		return
	}
	if f == nil {
		r.audit(audit.Record{Event: "route_refused", Direction: "c2s", Method: m.Method, Reason: "no such request"})
		return
	}
	r.flightMu.Lock()
	up := f.up
	if up == "" { // not sent yet: forward drops it or cancels it once sent
		f.cancel = m
	}
	r.flightMu.Unlock()
	if up != "" {
		r.sendCancel(f, m)
	}
}

func (r *router) sendCancel(f *flight, m *jsonrpc.Message) {
	params := m.Root.Get("params")
	f.c.take(f.up)
	r.done(f.p)
	f.c.write(jsonrpc.Serialize(with(m.Root, map[string]*jsonrpc.Value{"params": with(params, map[string]*jsonrpc.Value{"requestId": {Kind: jsonrpc.Number, Num: f.up}})})))
}

// fromServer handles a server's notification outside a listen stream (AC-14).
func (r *router) fromServer(c *conn, m *jsonrpc.Message) {
	drop := func(reason string) {
		r.audit(audit.Record{Event: "route_refused", Direction: "s2c", Method: m.Method, Reason: reason, Detail: map[string]any{"server_id": c.id}})
	}
	params := m.Root.Get("params")
	if p := r.partOf(c, params.Get("_meta").Get(subID)); p != nil {
		r.listenNotify(c, m, p)
		return
	}
	switch m.Method {
	case "notifications/cancelled": // on stdio, only to end a listen the server holds
		if p := r.partOf(c, params.Get("requestId")); p != nil {
			c.take(p.up)
			r.endPart(p)
			return
		}
		drop("no such listen")
	case "notifications/progress":
		t := m.Root.Get("params").Get("progressToken")
		r.flightMu.Lock()
		owner := (*conn)(nil)
		if t != nil {
			owner = r.progress[key(t)]
		}
		r.flightMu.Unlock()
		if owner != c {
			drop("aggregate:foreign_progress")
			return
		}
		r.toClient(jsonrpc.Serialize(m.Root))
	case "notifications/message": // deprecated; only while the server holds a client request
		if !c.holdsClientRequest() {
			drop("aggregate:log_outside_request")
			return
		}
		r.toClient(jsonrpc.Serialize(m.Root))
	default: // listen notifications: spec 009 T9
		drop("not routed")
	}
}

// routePrefix routes tools/call and prompts/get by the name's prefix up to
// the first "__", which is stripped (AC-10, T-23).
func (r *router) routePrefix(m *jsonrpc.Message) {
	params := m.Root.Get("params")
	kind := "tool"
	if m.Method == "prompts/get" {
		kind = "prompt"
	}
	name := ""
	if n := params.Get("name"); n != nil && n.Kind == jsonrpc.String {
		name = n.Str
	}
	sid, rest, ok := strings.Cut(name, "__")
	c := r.byID(sid)
	if !ok || rest == "" || c == nil {
		r.refuse(m, codeInvalidParams, "Unknown "+kind+": "+name)
		return
	}
	if !c.isAlive() {
		r.refuse(m, jsonrpc.CodeInternal, "server "+c.id+" unavailable")
		return
	}
	r.forward(c, m, with(params, map[string]*jsonrpc.Value{"name": str(rest)}))
}

// listKeys maps each listing method to its result array.
var listKeys = map[string]string{"tools/list": "tools", "prompts/list": "prompts", "resources/list": "resources", "resources/templates/list": "resourceTemplates"}

type snapshot struct {
	key   string // "tools" or "prompts"
	size  int    // bytes of items
	items [][]byte
	ttl   int64
	scope string
}

// list answers tools/list and prompts/list from a merged snapshot (AC-6, AC-7, AC-9).
func (r *router) list(m *jsonrpc.Message) {
	key := listKeys[m.Method]
	var snap *snapshot
	offset := 0
	if cur := m.Root.Get("params").Get("cursor"); cur != nil {
		id, off, _ := strings.Cut(cur.Str, ".")
		r.snapMu.Lock()
		snap = r.snaps[id]
		r.snapMu.Unlock()
		n, err := strconv.Atoi(off)
		if cur.Kind != jsonrpc.String || snap == nil || snap.key != key || err != nil || n <= 0 || n > len(snap.items) {
			r.refuse(m, codeInvalidParams, "Invalid cursor")
			return
		}
		offset = n
	} else {
		snap = r.snapshot(m.Method, key)
	}
	end := min(offset+pageSize, len(snap.items))
	var b bytes.Buffer
	b.WriteString(`{"jsonrpc":"2.0","id":` + string(jsonrpc.Serialize(m.ID)) + `,"result":{"resultType":"complete","` + key + `":[`)
	b.Write(bytes.Join(snap.items[offset:end], []byte(",")))
	b.WriteString("]")
	if end < len(snap.items) {
		b.WriteString(`,"nextCursor":` + string(jsonrpc.Serialize(str(r.cursorFor(snap)+"."+strconv.Itoa(end)))))
	}
	b.WriteString(`,"ttlMs":` + strconv.FormatInt(snap.ttl, 10) + `,"cacheScope":"` + snap.scope + `"}}`)
	r.toClient(b.Bytes())
}

func (r *router) cursorFor(s *snapshot) string {
	r.snapMu.Lock()
	defer r.snapMu.Unlock()
	for id, x := range r.snaps {
		if x == s {
			return id
		}
	}
	return "gone" // evicted meanwhile: the client's next page gets -32602 and it lists again
}

// snapshot lists every live server in full, through its own pipeline, and
// stores the merged, prefixed result under a random id.
func (r *router) snapshot(method, key string) *snapshot {
	cs := r.live()
	lists := make([][]*jsonrpc.Value, len(cs))
	results := make([]*jsonrpc.Value, len(cs))
	var wg sync.WaitGroup
	for i, c := range cs {
		wg.Add(1)
		go func() {
			defer wg.Done()
			items, last, err := r.listAll(c, method, key)
			if err != nil {
				r.audit(audit.Record{Event: "route_refused", Method: method, Reason: "aggregate:list_failed: " + err.Error(), Detail: map[string]any{"server_id": c.id}})
				return
			}
			lists[i], results[i] = items, last
		}()
	}
	wg.Wait()
	s := &snapshot{key: key}
	field := map[string]string{"resources": "uri", "resourceTemplates": "uriTemplate"}[key]
	owners := map[string][]string{} // resource URI or template string -> the servers that list it
	for i, items := range lists {
		for _, it := range items {
			if field != "" { // resources keep their URIs (decision 58)
				if v := it.Get(field); v != nil && v.Kind == jsonrpc.String && !slices.Contains(owners[v.Str], cs[i].id) {
					owners[v.Str] = append(owners[v.Str], cs[i].id)
				}
				continue
			}
			n := it.Get("name")
			if n == nil || n.Kind != jsonrpc.String || n.Str == "" {
				continue
			}
			full := cs[i].id + "__" + n.Str
			if len(full) > maxNameLen {
				r.audit(audit.Record{Event: "route_refused", Method: method, Reason: "aggregate:name_too_long", Detail: map[string]any{"server_id": cs[i].id, "name": n.Str}})
				continue
			}
			b := jsonrpc.Serialize(with(it, map[string]*jsonrpc.Value{"name": str(full)}))
			s.items, s.size = append(s.items, b), s.size+len(b)
		}
	}
	if field != "" { // AC-8: a URI or template claimed by two servers is left out for both
		conflicts := map[string]bool{}
		for _, items := range lists {
			for _, it := range items {
				v := it.Get(field)
				if v == nil || v.Kind != jsonrpc.String {
					continue
				}
				if len(owners[v.Str]) > 1 {
					if !conflicts[v.Str] {
						conflicts[v.Str] = true
						r.audit(audit.Record{Event: "route_refused", Method: method, Reason: "aggregate:uri_conflict", Detail: map[string]any{field: v.Str, "server_ids": owners[v.Str]}})
					}
					continue
				}
				b := jsonrpc.Serialize(it)
				s.items, s.size = append(s.items, b), s.size+len(b)
			}
		}
	}
	s.ttl, s.scope = cacheFields(results)
	b := make([]byte, 16)
	rand.Read(b)
	id := hex.EncodeToString(b)
	r.snapMu.Lock()
	switch key { // the routing index of AC-11, from the latest listing
	case "resources":
		r.resIndex = owners
	case "resourceTemplates":
		r.tmplIndex = []tmplOwner{}
		for i, items := range lists {
			for _, it := range items {
				if v := it.Get(field); v != nil && v.Kind == jsonrpc.String {
					r.tmplIndex = append(r.tmplIndex, tmplOwner{cs[i].id, v.Str, uritmpl.Level1(v.Str)})
				}
			}
		}
	}
	r.snaps[id] = s
	r.snapOrder = append(r.snapOrder, id)
	r.snapBytes += s.size
	for len(r.snapOrder) > maxSnapshots || (r.snapBytes > maxSnapshotBytes && len(r.snapOrder) > 1) { // oldest first
		r.snapBytes -= r.snaps[r.snapOrder[0]].size
		delete(r.snaps, r.snapOrder[0])
		r.snapOrder = r.snapOrder[1:]
	}
	r.snapMu.Unlock()
	return s
}

// listAll follows one server's nextCursor within spec 003 AC-15c's caps. It
// returns the items and the result to take ttlMs and cacheScope from (the
// last page's).
func (r *router) listAll(c *conn, method, key string) ([]*jsonrpc.Value, *jsonrpc.Value, error) {
	var items []*jsonrpc.Value
	var last *jsonrpc.Value
	cursor, total := "", 0
	for page := 0; ; page++ {
		if page == maxUpstreamPages {
			return nil, nil, errors.New("more than 100 pages")
		}
		params := ownMeta
		if cursor != "" {
			params = `{"cursor":` + string(jsonrpc.Serialize(str(cursor))) + "," + ownMeta[1:]
		}
		m, err := c.call(context.Background(), r.o.Timeout, method, params)
		if err != nil {
			return nil, nil, err
		}
		res := m.Root.Get("result")
		if res == nil {
			return nil, nil, errors.New("error response")
		}
		if total += len(jsonrpc.Serialize(res)); total > maxUpstreamBytes {
			return nil, nil, errors.New("more than 16 MiB")
		}
		if l := res.Get(key); l != nil && l.Kind == jsonrpc.Array {
			items = append(items, l.Elems...)
		}
		last = res
		next := res.Get("nextCursor")
		if next == nil || next.Kind != jsonrpc.String || next.Str == "" {
			return items, last, nil
		}
		cursor = next.Str
	}
}
