package aggregate

import (
	"strings"
	"sync"
	"time"

	"github.com/1337-llama/robust-mcp-bulwark/internal/audit"
	"github.com/1337-llama/robust-mcp-bulwark/internal/jsonrpc"
)

const (
	subID    = "io.modelcontextprotocol/subscriptionId"
	maxEarly = 256 // notifications held per listen before its acknowledgment
)

// listChanged maps each boolean of the 2026-07-28 SubscriptionFilter to the
// capability that must advertise it and the notification it enables.
var listChanged = []struct{ filter, capability, method string }{
	{"toolsListChanged", "tools", "notifications/tools/list_changed"},
	{"promptsListChanged", "prompts", "notifications/prompts/list_changed"},
	{"resourcesListChanged", "resources", "notifications/resources/list_changed"},
}

// listen is one client subscriptions/listen, split into one part per server (AC-15).
type listen struct {
	client *jsonrpc.Value // the client's listen id
	params *jsonrpc.Value
	parts  []*part

	mu      sync.Mutex
	acked   bool     // the client got its acknowledgment
	waiting int      // parts not yet acknowledged
	early   [][]byte // notifications held until the client's acknowledgment
	lost    int      // early notifications dropped past maxEarly
	ackCh   chan struct{}
	ackOnce sync.Once
	types   []string // the list_changed methods the client's acknowledgment holds
}

type part struct {
	l     *listen
	c     *conn
	up    string
	bools map[string]bool // what Bulwark asked for
	uris  []string
	ack   map[string]bool // what the server acknowledged: booleans and URIs
	done  bool            // acknowledged, failed or timed out
	acked bool            // the server acknowledged it
	ended bool
}

// acknowledged reports whether the server acknowledged the part.
func (p *part) acknowledged() bool {
	p.l.mu.Lock()
	defer p.l.mu.Unlock()
	return p.acked
}

func (r *router) listen(m *jsonrpc.Message) {
	params := m.Root.Get("params")
	f := params.Get("notifications")
	l := &listen{client: m.ID, params: params, ackCh: make(chan struct{})}
	byConn := map[*conn]*part{}
	partFor := func(c *conn) *part {
		if byConn[c] == nil {
			byConn[c] = &part{l: l, c: c, bools: map[string]bool{}, ack: map[string]bool{}}
		}
		return byConn[c]
	}
	live := r.live()
	for _, lc := range listChanged { // a: each boolean to every server advertising it
		if v := f.Get(lc.filter); v == nil || v.Kind != jsonrpc.Bool || !v.Bool {
			continue
		}
		for _, c := range live {
			if v := c.capabilities().Get(lc.capability).Get("listChanged"); v != nil && v.Kind == jsonrpc.Bool && v.Bool {
				partFor(c).bools[lc.filter] = true
			}
		}
	}
	if subs := f.Get("resourceSubscriptions"); subs != nil && subs.Kind == jsonrpc.Array { // a: each URI to its owner only
		for _, u := range subs.Elems {
			if u.Kind != jsonrpc.String {
				continue
			}
			c, why := r.resolveURI(u.Str, false)
			if c != nil && !c.isAlive() {
				c, why = nil, "server "+c.id+" unavailable"
			}
			if c == nil {
				r.audit(audit.Record{Event: "route_refused", Direction: "c2s", Method: m.Method, Reason: why, Detail: map[string]any{"uri": u.Str}})
				continue
			}
			p := partFor(c)
			p.uris = append(p.uris, u.Str)
		}
	}
	ck := key(m.ID)
	r.flightMu.Lock()
	_, dup := r.flight[ck]
	if !dup {
		_, dup = r.listens[ck]
	}
	if !dup {
		r.listens[ck] = l
	}
	r.flightMu.Unlock()
	if dup {
		r.refuse(m, jsonrpc.CodeInvalid, "Request id already in use")
		return
	}
	for _, c := range live { // configuration order
		if p := byConn[c]; p != nil {
			l.parts = append(l.parts, p)
		}
	}
	l.waiting = len(l.parts)
	for _, p := range l.parts {
		r.openPart(p)
	}
	if len(l.parts) > 0 {
		select { // b: wait for every part, or the timeout
		case <-l.ackCh:
		case <-time.After(r.o.Timeout):
		}
	}
	r.acknowledge(l)
}

// openPart sends one server its part of the filter, with the client's _meta.
func (r *router) openPart(p *part) {
	filter := &jsonrpc.Value{Kind: jsonrpc.Object}
	for _, lc := range listChanged {
		if p.bools[lc.filter] {
			filter.Members = append(filter.Members, jsonrpc.Member{Name: lc.filter, Value: &jsonrpc.Value{Kind: jsonrpc.Bool, Bool: true}})
		}
	}
	if len(p.uris) > 0 {
		arr := &jsonrpc.Value{Kind: jsonrpc.Array}
		for _, u := range p.uris {
			arr.Elems = append(arr.Elems, str(u))
		}
		filter.Members = append(filter.Members, jsonrpc.Member{Name: "resourceSubscriptions", Value: arr})
	}
	p.up = p.c.add(&pend{listen: p})
	r.flightMu.Lock()
	r.parts[p.c.id+" "+p.up] = p
	r.flightMu.Unlock()
	line := jsonrpc.Serialize(&jsonrpc.Value{Kind: jsonrpc.Object, Members: []jsonrpc.Member{
		{Name: "jsonrpc", Value: str("2.0")}, {Name: "id", Value: &jsonrpc.Value{Kind: jsonrpc.Number, Num: p.up}},
		{Name: "method", Value: str("subscriptions/listen")}, {Name: "params", Value: with(p.l.params, map[string]*jsonrpc.Value{"notifications": filter})},
	}})
	if p.c.write(line) != nil {
		r.partAcked(p, nil)
	}
}

// partAcked records one server's acknowledgment (nil: it failed).
func (r *router) partAcked(p *part, f *jsonrpc.Value) {
	l := p.l
	l.mu.Lock()
	defer l.mu.Unlock()
	if p.done {
		return
	}
	p.done, p.acked = true, true
	for _, lc := range listChanged {
		if v := f.Get(lc.filter); p.bools[lc.filter] && v != nil && v.Kind == jsonrpc.Bool && v.Bool {
			p.ack[lc.filter] = true
		}
	}
	if subs := f.Get("resourceSubscriptions"); subs != nil && subs.Kind == jsonrpc.Array {
		for _, u := range subs.Elems {
			for _, mine := range p.uris { // only URIs Bulwark sent this server
				if u.Kind == jsonrpc.String && u.Str == mine {
					p.ack["uri "+mine] = true
				}
			}
		}
	}
	if l.waiting--; l.waiting <= 0 {
		l.ackOnce.Do(func() { close(l.ackCh) })
	}
}

// acknowledge sends the client one merged acknowledgment (AC-15b): a boolean
// if any server acknowledged it, a URI if its owner did.
func (r *router) acknowledge(l *listen) {
	l.mu.Lock()
	defer l.mu.Unlock()
	merged := &jsonrpc.Value{Kind: jsonrpc.Object}
	for _, lc := range listChanged {
		for _, p := range l.parts {
			if p.ack[lc.filter] {
				merged.Members = append(merged.Members, jsonrpc.Member{Name: lc.filter, Value: &jsonrpc.Value{Kind: jsonrpc.Bool, Bool: true}})
				l.types = append(l.types, lc.method)
				break
			}
		}
	}
	uris := &jsonrpc.Value{Kind: jsonrpc.Array}
	for _, p := range l.parts {
		p.done = true // a part that didn't answer in time acknowledged nothing
		for _, u := range p.uris {
			if p.ack["uri "+u] {
				uris.Elems = append(uris.Elems, str(u))
			}
		}
	}
	if len(uris.Elems) > 0 {
		merged.Members = append(merged.Members, jsonrpc.Member{Name: "resourceSubscriptions", Value: uris})
	}
	r.toClient(jsonrpc.Serialize(&jsonrpc.Value{Kind: jsonrpc.Object, Members: []jsonrpc.Member{
		{Name: "jsonrpc", Value: str("2.0")}, {Name: "method", Value: str("notifications/subscriptions/acknowledged")},
		{Name: "params", Value: &jsonrpc.Value{Kind: jsonrpc.Object, Members: []jsonrpc.Member{
			{Name: "notifications", Value: merged},
			{Name: "_meta", Value: &jsonrpc.Value{Kind: jsonrpc.Object, Members: []jsonrpc.Member{{Name: subID, Value: l.client}}}},
		}}},
	}}))
	l.acked = true
	for _, b := range l.early {
		r.toClient(b)
	}
	l.early = nil
	if l.lost > 0 {
		r.audit(audit.Record{Event: "route_refused", Direction: "s2c", Method: "subscriptions/listen", JSONRPCID: jsonrpc.Serialize(l.client), Reason: "aggregate:listen_buffer_full", Detail: map[string]any{"dropped": l.lost}})
	}
}

func (r *router) partOf(c *conn, up *jsonrpc.Value) *part {
	if up == nil {
		return nil
	}
	r.flightMu.Lock()
	defer r.flightMu.Unlock()
	return r.parts[c.id+" "+key(up)]
}

// listenNotify handles a server notification on one of its listen parts (AC-15c, d).
func (r *router) listenNotify(c *conn, m *jsonrpc.Message, p *part) {
	params := m.Root.Get("params")
	if m.Method == "notifications/subscriptions/acknowledged" {
		r.partAcked(p, params.Get("notifications"))
		return
	}
	drop := func(reason string) {
		r.audit(audit.Record{Event: "route_refused", Direction: "s2c", Method: m.Method, Reason: reason, Detail: map[string]any{"server_id": c.id}})
	}
	p.l.mu.Lock()
	acked := map[string]bool{}
	for k, v := range p.ack {
		acked[k] = v
	}
	p.l.mu.Unlock()
	switch m.Method {
	case "notifications/resources/updated":
		u := params.Get("uri")
		if u == nil || u.Kind != jsonrpc.String || !underAcked(u.Str, acked) {
			drop("aggregate:foreign_update")
			return
		}
		if owner, why := r.ownerOf(u.Str); (owner != nil && owner != c) || why == "aggregate:uri_conflict" {
			drop("aggregate:foreign_update")
			return
		}
	default:
		ok := false
		for _, lc := range listChanged {
			if m.Method == lc.method {
				ok = acked[lc.filter]
			}
		}
		if ok {
			r.invalidate() // d: an acknowledged list_changed drops every snapshot
		}
		if !ok {
			drop("not acknowledged")
			return
		}
	}
	meta := with(params.Get("_meta"), map[string]*jsonrpc.Value{subID: p.l.client})
	b := jsonrpc.Serialize(with(m.Root, map[string]*jsonrpc.Value{"params": with(params, map[string]*jsonrpc.Value{"_meta": meta})}))
	p.l.mu.Lock()
	defer p.l.mu.Unlock()
	if !p.l.acked {
		if len(p.l.early) < maxEarly {
			p.l.early = append(p.l.early, b)
		} else {
			p.l.lost++
		}
		return
	}
	r.toClient(b)
}

// invalidate drops every snapshot and the URI index (AC-15d).
func (r *router) invalidate() {
	r.snapMu.Lock()
	defer r.snapMu.Unlock()
	r.snaps, r.snapOrder, r.snapBytes = map[string]*snapshot{}, nil, 0
	if r.resIndex != nil {
		r.staleRes = r.resIndex
	}
	if r.tmplIndex != nil {
		r.staleTmpl = r.tmplIndex
	}
	r.resIndex, r.tmplIndex = nil, nil
}

// endPart: a server ended its part (a listen result or its own cancel). When
// every part has ended, the client's listen ends with a result (AC-15e).
func (r *router) endPart(p *part) {
	l := p.l
	l.mu.Lock()
	p.ended = true
	all := true
	for _, x := range l.parts {
		all = all && x.ended
	}
	l.mu.Unlock()
	r.flightMu.Lock()
	delete(r.parts, p.c.id+" "+p.up)
	gone := r.listens[key(l.client)] != l
	if all {
		delete(r.listens, key(l.client))
	}
	r.flightMu.Unlock()
	if all && !gone {
		r.toClient(listenResult(l))
	}
}

// listenResult is the client's subscriptions/listen result, which ends it.
func listenResult(l *listen) []byte {
	return jsonrpc.Serialize(&jsonrpc.Value{Kind: jsonrpc.Object, Members: []jsonrpc.Member{
		{Name: "jsonrpc", Value: str("2.0")}, {Name: "id", Value: l.client},
		{Name: "result", Value: &jsonrpc.Value{Kind: jsonrpc.Object, Members: []jsonrpc.Member{
			{Name: "resultType", Value: str("complete")},
			{Name: "_meta", Value: &jsonrpc.Value{Kind: jsonrpc.Object, Members: []jsonrpc.Member{{Name: subID, Value: l.client}}}},
		}}},
	}})
}

// endListen ends the whole client listen when p's HTTP stream closed after
// its acknowledgment (spec 012 AC-12, decision 62): every other open part is
// cancelled, and the client gets the listen result, so it knows to listen again.
func (r *router) endListen(p *part) {
	l := p.l
	r.flightMu.Lock()
	gone := r.listens[key(l.client)] != l
	delete(r.listens, key(l.client))
	r.flightMu.Unlock()
	for _, x := range l.parts {
		l.mu.Lock()
		ended := x.ended
		x.ended = true
		l.mu.Unlock()
		r.flightMu.Lock()
		delete(r.parts, x.c.id+" "+x.up)
		r.flightMu.Unlock()
		if ended || x == p {
			continue
		}
		x.c.take(x.up)
		x.c.write([]byte(`{"jsonrpc":"2.0","method":"notifications/cancelled","params":{"requestId":` + x.up + `}}`))
	}
	if !gone {
		r.toClient(listenResult(l))
	}
}

// cancelListen sends the client's cancel to every open part (AC-15e).
func (r *router) cancelListen(m *jsonrpc.Message, l *listen) {
	r.flightMu.Lock()
	delete(r.listens, key(l.client))
	r.flightMu.Unlock()
	params := m.Root.Get("params")
	for _, p := range l.parts {
		l.mu.Lock()
		ended := p.ended
		l.mu.Unlock()
		if ended {
			continue
		}
		p.c.take(p.up)
		r.flightMu.Lock()
		delete(r.parts, p.c.id+" "+p.up)
		r.flightMu.Unlock()
		p.c.write(jsonrpc.Serialize(with(m.Root, map[string]*jsonrpc.Value{"params": with(params, map[string]*jsonrpc.Value{"requestId": {Kind: jsonrpc.Number, Num: p.up}})})))
	}
}

// underAcked reports whether uri is a URI the part acknowledged, or a
// sub-resource of one (2026-07-28 ResourceUpdatedNotificationParams.uri).
func underAcked(uri string, acked map[string]bool) bool {
	for k, v := range acked {
		a, ok := strings.CutPrefix(k, "uri ")
		if v && ok && (uri == a || strings.HasPrefix(uri, strings.TrimSuffix(a, "/")+"/")) {
			return true
		}
	}
	return false
}

// partsOn returns the open listens' parts on one server.
func (r *router) partsOn(c *conn) []*part {
	r.flightMu.Lock()
	defer r.flightMu.Unlock()
	var ps []*part
	for _, l := range r.listens {
		for _, p := range l.parts {
			if p.c == c {
				ps = append(ps, p)
			}
		}
	}
	return ps
}

// changed handles a server going down or coming back (AC-15f, AC-16): the
// merged listings are dropped, a restarted server gets its listen parts
// again, and each open listen hears list_changed for the types it holds.
func (r *router) changed(c *conn, up bool) {
	r.invalidate()
	for _, p := range r.partsOn(c) {
		r.flightMu.Lock()
		delete(r.parts, c.id+" "+p.up)
		r.flightMu.Unlock()
		l := p.l
		if up {
			l.mu.Lock()
			p.done, p.ended, p.ack = false, false, map[string]bool{}
			l.mu.Unlock()
			r.openPart(p)
		}
		l.mu.Lock()
		types := l.types
		l.mu.Unlock()
		for _, method := range types {
			r.toClient(jsonrpc.Serialize(&jsonrpc.Value{Kind: jsonrpc.Object, Members: []jsonrpc.Member{
				{Name: "jsonrpc", Value: str("2.0")}, {Name: "method", Value: str(method)},
				{Name: "params", Value: &jsonrpc.Value{Kind: jsonrpc.Object, Members: []jsonrpc.Member{
					{Name: "_meta", Value: &jsonrpc.Value{Kind: jsonrpc.Object, Members: []jsonrpc.Member{{Name: subID, Value: l.client}}}},
				}}},
			}}))
		}
	}
}

// endParts ends a server's parts when it is down for good.
func (r *router) endParts(c *conn) {
	for _, p := range r.partsOn(c) {
		r.endPart(p)
	}
}
