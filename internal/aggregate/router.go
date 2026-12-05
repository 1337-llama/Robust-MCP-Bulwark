// Package aggregate is the router of `bulwark serve` (DESIGN.md §5.11; spec
// 009). It presents several upstream servers to one stdio client. Each
// upstream keeps its own v0.1 pipeline (one proxy.Run per server, over
// in-memory pipes); the router answers discovery itself, merges listings,
// routes each request to exactly one server, and never broadcasts.
package aggregate

import (
	"bufio"
	"context"
	"errors"
	"io"
	"strconv"
	"sync"
	"time"

	"github.com/1337-llama/robust-mcp-bulwark/internal/audit"
	"github.com/1337-llama/robust-mcp-bulwark/internal/jsonrpc"
)

// GatewayID is the audit stream of the router's own events (FR-041: server
// IDs can't start with "_", so no server shares it).
const GatewayID = "_gateway"

// Auditor is the _gateway audit stream.
type Auditor interface {
	Write(audit.Record) error
}

// Upstream is one configured server. Run is its v0.1 gateway (proxy.Run with
// that server's pipeline): stdin carries client messages to it, stdout its
// messages back. Run returns when stdin is closed and the server has stopped.
type Upstream struct {
	ID   string
	Run  func(ctx context.Context, stdin io.Reader, stdout io.Writer) (int, error)
	HTTP bool // a url: server: a listen part that ends ends the whole client listen (spec 012 AC-12)
}

type Options struct {
	Upstreams    []Upstream // in configuration order
	Audit        Auditor
	MaxMessage   int
	MaxDepth     int
	ConfigDigest string
	Version      string
	Timeout      time.Duration                        // limits.gateway_request_timeout: Bulwark's own requests
	RestartLimit int                                  // restarts of a server that exits (AC-16)
	After        func(time.Duration) <-chan time.Time // the backoff clock; time.After if nil

	testHook func(*router)
}

type conn struct {
	id  string
	up  Upstream
	wmu sync.Mutex    // serializes writes; never held with mu, so the reader is never blocked by a writer
	sup chan struct{} // closed when the supervisor has stopped

	mu      sync.Mutex
	in      *io.PipeWriter // the current generation's
	done    chan struct{}  // closed when the current generation has stopped
	err     error          // the first Bulwark failure of any generation
	alive   bool
	caps    *jsonrpc.Value   // capabilities from the last discover
	next    int64            // one counter for own and forwarded requests, so their ids never collide
	pending map[string]*pend // by upstream id
}

// pend is one request in flight to a server: Bulwark's own (ch) or a
// client's (client is the client's id, restored on the response).
type pend struct {
	ch     chan *jsonrpc.Message
	client *jsonrpc.Value // the client's id
	token  string         // the request's progressToken (serialized), if any
	listen *part          // a listen part Bulwark opened
}

func (c *conn) add(p *pend) string {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.next++
	id := strconv.FormatInt(c.next, 10)
	c.pending[id] = p
	return id
}

func (c *conn) take(id string) *pend {
	c.mu.Lock()
	defer c.mu.Unlock()
	p := c.pending[id]
	delete(c.pending, id)
	return p
}

// write sends one line to the server's pipeline.
func (c *conn) write(b []byte) error {
	c.mu.Lock()
	in := c.in
	c.mu.Unlock()
	if in == nil {
		return errors.New("server not running")
	}
	c.wmu.Lock()
	defer c.wmu.Unlock()
	_, err := in.Write(append(b, '\n'))
	return err
}

func (c *conn) current() chan struct{} {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.done
}

func (c *conn) holdsClientRequest() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	for _, p := range c.pending {
		if p.client != nil {
			return true
		}
	}
	return false
}

func (c *conn) capabilities() *jsonrpc.Value {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.caps
}

func (c *conn) isAlive() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.alive
}

// call sends Bulwark's own request and waits for its response.
func (c *conn) call(ctx context.Context, timeout time.Duration, method, params string) (*jsonrpc.Message, error) {
	ch := make(chan *jsonrpc.Message, 1)
	id := c.add(&pend{ch: ch})
	defer c.take(id)
	done := c.current()
	if err := c.write([]byte(`{"jsonrpc":"2.0","id":` + id + `,"method":"` + method + `","params":` + params + `}`)); err != nil {
		return nil, err
	}
	t := time.NewTimer(timeout)
	defer t.Stop()
	select {
	case m := <-ch:
		return m, nil
	case <-t.C:
		return nil, errTimeout
	case <-done:
		return nil, errors.New("server exited")
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

var errTimeout = errors.New("timeout")

type router struct {
	o        Options
	out      io.Writer
	outMu    sync.Mutex
	upstream []*conn
	stop     chan struct{} // closed when serve is stopping

	snapMu    sync.Mutex
	snaps     map[string]*snapshot
	snapOrder []string            // oldest first, at most maxSnapshots (AC-6)
	snapBytes int                 // at most maxSnapshotBytes, except for the newest
	resIndex  map[string][]string // URI -> servers that listed it (AC-11); nil until listed

	tmplIndex []tmplOwner         // every server's templates; nil until listed
	staleRes  map[string][]string // the index before the last invalidation, for ownerOf
	staleTmpl []tmplOwner

	flightMu sync.Mutex
	flight   map[string]*flight // client request id -> where it went (AC-14)
	progress map[string]*conn   // progressToken -> the server holding its request
	listens  map[string]*listen // client listen id -> its parts (AC-15)
	parts    map[string]*part   // "<server> <upstream id>" -> listen part
}

// Run serves the client on stdin and stdout until stdin closes. It returns 0,
// or 70 with the error if Bulwark itself failed (spec 009 AC-17).
func Run(ctx context.Context, o Options, stdin io.Reader, stdout io.Writer) (int, error) {
	if o.MaxMessage == 0 {
		o.MaxMessage = 4 << 20
	}
	if o.MaxDepth == 0 {
		o.MaxDepth = 64
	}
	if o.Timeout == 0 {
		o.Timeout = 10 * time.Second
	}
	if o.After == nil {
		o.After = time.After
	}
	r := &router{o: o, out: stdout, stop: make(chan struct{}), snaps: map[string]*snapshot{}, flight: map[string]*flight{}, progress: map[string]*conn{},
		listens: map[string]*listen{}, parts: map[string]*part{}}
	ids := make([]string, 0, len(o.Upstreams))
	for _, u := range o.Upstreams {
		ids = append(ids, u.ID)
	}
	r.audit(audit.Record{Event: "start", Detail: map[string]any{"server_ids": ids, "config_digest": o.ConfigDigest, "version": o.Version}})
	for _, u := range o.Upstreams {
		r.upstream = append(r.upstream, &conn{id: u.ID, up: u, sup: make(chan struct{}), pending: map[string]*pend{}})
	}
	if o.testHook != nil {
		o.testHook(r)
	}
	var wg sync.WaitGroup
	for _, c := range r.upstream {
		wg.Add(1)
		go r.supervise(ctx, c, wg.Done)
	}
	wg.Wait() // every server has had its first discover (AC-16)
	clientDone := make(chan struct{})
	go func() { r.clientLoop(stdin); close(clientDone) }()
	select {
	case <-clientDone:
	case <-ctx.Done(): // a signal: each proxy also stops its own server (spec 002 AC-5a)
	}
	close(r.stop)
	var errs []error
	for _, c := range r.upstream {
		c.mu.Lock()
		if c.in != nil {
			c.in.Close() // the proxy stops its server as wrap does (spec 002 AC-4)
		}
		c.mu.Unlock()
		<-c.sup
		errs = append(errs, c.err)
	}
	code := 0
	err := errors.Join(errs...)
	if err != nil {
		code = 70
	}
	r.audit(audit.Record{Event: "stop", Detail: map[string]any{"exit_code": code}})
	return code, err
}

// launch starts one generation of a server's gateway; nil if serve is stopping.
func (r *router) launch(ctx context.Context, c *conn) (chan struct{}, func()) {
	ctx, cancel := context.WithCancel(ctx)
	inR, inW := io.Pipe()
	outR, outW := io.Pipe()
	done := make(chan struct{})
	c.mu.Lock()
	select {
	case <-r.stop:
		c.mu.Unlock()
		cancel()
		return nil, nil
	default:
	}
	c.in, c.done = inW, done
	c.mu.Unlock()
	go func() {
		_, err := c.up.Run(ctx, inR, outW)
		c.mu.Lock()
		if c.err == nil {
			c.err = err
		}
		c.mu.Unlock()
		inR.Close()
		outW.Close()
		cancel()
		close(done)
	}()
	go r.upstreamLoop(c, outR)
	return done, func() { cancel(); inW.Close() }
}

// supervise runs a server and restarts it when it exits, with backoff 1, 2,
// 4 s... at most RestartLimit times (AC-16). ready is called once the first
// discover has been answered or has failed.
func (r *router) supervise(ctx context.Context, c *conn, ready func()) {
	defer close(c.sup)
	for restarts := 0; ; restarts++ {
		done, kill := r.launch(ctx, c)
		if done == nil {
			ready()
			return
		}
		r.probe(ctx, c)
		reason := "exited"
		switch {
		case restarts == 0:
			ready()
		case c.isAlive():
			r.audit(audit.Record{Event: "server_up", Detail: map[string]any{"server_id": c.id, "restarts": restarts}})
			r.changed(c, true)
		default: // a restart that fails discover is stopped and counts as a failed restart
			kill()
			reason = "restart failed discover"
		}
		<-done
		select {
		case <-r.stop:
			return
		default:
		}
		r.down(c, reason)
		if restarts >= r.o.RestartLimit {
			r.endParts(c) // down for good: its parts of open listens end
			return
		}
		select {
		case <-r.o.After(time.Duration(1<<restarts) * time.Second):
		case <-r.stop:
			return
		}
	}
}

// down marks a server down: pending client requests get -32603, and a
// client with an open listen hears list_changed (AC-16).
func (r *router) down(c *conn, reason string) {
	c.mu.Lock()
	c.alive = false
	pending := c.pending
	c.pending = map[string]*pend{}
	c.mu.Unlock()
	r.audit(audit.Record{Event: "server_down", Reason: reason, Detail: map[string]any{"server_id": c.id}})
	for _, p := range pending {
		if p.client != nil {
			r.done(p)
			r.toClient(jsonrpc.ErrorResponse(p.client, jsonrpc.CodeInternal, "server "+c.id+" unavailable", nil))
		}
	}
	r.changed(c, false)
}

// upstreamLoop reads one server's messages, as its pipeline forwarded them.
func (r *router) upstreamLoop(c *conn, out io.Reader) {
	br := bufio.NewReaderSize(out, 64*1024)
	for {
		line, err := jsonrpc.ReadLine(br, r.o.MaxMessage)
		if err == jsonrpc.ErrTooLong {
			continue // the server's own pipeline already enforces the limit
		}
		if err != nil {
			return
		}
		m, err := jsonrpc.Parse(line, r.o.MaxDepth)
		if err != nil {
			continue
		}
		if m.Kind == jsonrpc.Response {
			p := c.take(key(m.ID))
			switch {
			case p == nil: // late (timed out) or unknown: the client never asked for it
			case p.listen != nil && c.up.HTTP && p.listen.acknowledged():
				r.endListen(p.listen) // spec 012 AC-12: the HTTP stream closed after its acknowledgment; before it, or on stdio, the per-part rule
			case p.listen != nil:
				r.endPart(p.listen)
			case p.ch != nil:
				select {
				case p.ch <- m:
				default:
				}
			default:
				r.done(p)
				r.toClient(jsonrpc.Serialize(with(m.Root, map[string]*jsonrpc.Value{"id": p.client})))
			}
			continue
		}
		if m.Kind == jsonrpc.Notification {
			r.fromServer(c, m)
			continue
		}
		// 2026-07-28: a server must not send requests on stdio (its pipeline already refuses them).
		r.audit(audit.Record{Event: "protocol_violation", Direction: "s2c", Method: m.Method, Reason: "server request", Detail: map[string]any{"server_id": c.id}})
	}
}

func key(id *jsonrpc.Value) string { return string(jsonrpc.Serialize(id)) }

func (r *router) clientLoop(stdin io.Reader) {
	br := bufio.NewReaderSize(stdin, 64*1024)
	for {
		line, err := jsonrpc.ReadLine(br, r.o.MaxMessage)
		if err == jsonrpc.ErrTooLong {
			r.audit(audit.Record{Event: "limit_exceeded", Direction: "c2s", Reason: "message size"})
			r.toClient(jsonrpc.ErrorResponse(nil, jsonrpc.CodeLimit, "Message too large", nil))
			continue
		}
		if err != nil {
			return
		}
		r.fromClient(line)
	}
}

func (r *router) fromClient(line []byte) {
	m, err := jsonrpc.Parse(line, r.o.MaxDepth)
	if err != nil {
		var je *jsonrpc.Error
		errors.As(err, &je)
		event := "protocol_violation"
		if je.Code == jsonrpc.CodeLimit {
			event = "limit_exceeded" // as the proxy records it
		}
		r.audit(audit.Record{Event: event, Direction: "c2s", Reason: je.Msg})
		if kind, id := jsonrpc.RouteScan(line); kind == jsonrpc.Request {
			r.toClient(jsonrpc.ErrorResponse(id, je.Code, je.Msg, nil))
		}
		return
	}
	switch m.Kind {
	case jsonrpc.Request:
		if !r.revisionOK(m) {
			return
		}
		switch routes[m.Method] {
		case self:
			if m.Method == "server/discover" {
				go r.discover(m)
			} else {
				go r.listen(m)
			}
		case merge:
			go r.list(m)
		case prefix:
			r.routed(m, r.routePrefix)
		case byURI:
			r.routed(m, r.routeURI) // may list first (ensureIndex)
		case byRef:
			r.routed(m, r.routeRef)
		default:
			r.refuse(m, jsonrpc.CodeMethodNotFound, "Method not found")
		}
	case jsonrpc.Notification:
		if m.Method == "notifications/cancelled" {
			r.cancel(m)
			return
		}
		r.audit(audit.Record{Event: "route_refused", Direction: "c2s", Method: m.Method, Reason: "not routed"})
	default: // AC-13: a client notification or response is never routed
		r.audit(audit.Record{Event: "route_refused", Direction: "c2s", Method: m.Method, Reason: "not routed"})
	}
}

func (r *router) refuse(m *jsonrpc.Message, code int, msg string) {
	r.unreserve(m.ID)
	r.audit(audit.Record{Event: "route_refused", Direction: "c2s", Method: m.Method, JSONRPCID: jsonrpc.Serialize(m.ID), Reason: msg})
	r.toClient(jsonrpc.ErrorResponse(m.ID, code, msg, nil))
}

func (r *router) toClient(b []byte) {
	r.outMu.Lock()
	defer r.outMu.Unlock()
	r.out.Write(append(b, '\n'))
}

func (r *router) audit(rec audit.Record) {
	if r.o.Audit == nil {
		return
	}
	rec.ServerID = GatewayID
	r.o.Audit.Write(rec)
}
