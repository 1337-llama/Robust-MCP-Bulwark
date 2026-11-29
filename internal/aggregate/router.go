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
	"sync"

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
	ID  string
	Run func(ctx context.Context, stdin io.Reader, stdout io.Writer) (int, error)
}

type Options struct {
	Upstreams    []Upstream // in configuration order
	Audit        Auditor
	MaxMessage   int
	MaxDepth     int
	ConfigDigest string
	Version      string
}

type conn struct {
	id   string
	in   *io.PipeWriter
	done chan struct{}
	err  error
}

type router struct {
	o        Options
	out      io.Writer
	outMu    sync.Mutex
	upstream []*conn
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
	r := &router{o: o, out: stdout}
	ids := make([]string, 0, len(o.Upstreams))
	for _, u := range o.Upstreams {
		ids = append(ids, u.ID)
	}
	r.audit(audit.Record{Event: "start", Detail: map[string]any{"server_ids": ids, "config_digest": o.ConfigDigest, "version": o.Version}})
	for _, u := range o.Upstreams {
		r.upstream = append(r.upstream, r.start(ctx, u))
	}
	clientDone := make(chan struct{})
	go func() { r.clientLoop(stdin); close(clientDone) }()
	select {
	case <-clientDone:
	case <-ctx.Done(): // a signal: each proxy also stops its own server (spec 002 AC-5a)
	}
	var errs []error
	for _, c := range r.upstream {
		c.in.Close() // the proxy stops its server as wrap does (spec 002 AC-4)
		<-c.done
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

func (r *router) start(ctx context.Context, u Upstream) *conn {
	inR, inW := io.Pipe()
	outR, outW := io.Pipe()
	c := &conn{id: u.ID, in: inW, done: make(chan struct{})}
	go func() {
		_, c.err = u.Run(ctx, inR, outW)
		inR.Close()
		outW.Close()
		close(c.done)
	}()
	go r.upstreamLoop(c, outR)
	return c
}

// upstreamLoop reads one server's messages. Routing them back to the client
// comes with the request routes (spec 009 T5 onward); until then nothing is
// sent upstream, so nothing comes back but what the server sends unasked.
func (r *router) upstreamLoop(c *conn, out io.Reader) {
	br := bufio.NewReaderSize(out, 64*1024)
	for {
		if _, err := jsonrpc.ReadLine(br, r.o.MaxMessage); err != nil && err != jsonrpc.ErrTooLong {
			return
		}
	}
}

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
		r.audit(audit.Record{Event: "protocol_violation", Direction: "c2s", Reason: je.Msg})
		if kind, id := jsonrpc.RouteScan(line); kind == jsonrpc.Request {
			r.toClient(jsonrpc.ErrorResponse(id, je.Code, je.Msg, nil))
		}
		return
	}
	switch m.Kind {
	case jsonrpc.Request:
		r.refuse(m, jsonrpc.CodeMethodNotFound, "Method not found")
	default: // AC-13: a client notification or response is never routed
		r.audit(audit.Record{Event: "route_refused", Direction: "c2s", Method: m.Method, Reason: "not routed"})
	}
}

func (r *router) refuse(m *jsonrpc.Message, code int, msg string) {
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
