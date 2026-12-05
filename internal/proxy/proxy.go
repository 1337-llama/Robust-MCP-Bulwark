// Package proxy runs `bulwark wrap`: it starts the upstream server as a child
// process and passes every JSON-RPC line through the pipeline in both
// directions (DESIGN.md §5.1; spec 002 AC-1 to AC-14, AC-18, AC-19, AC-24,
// AC-26a). Only re-serialized, parsed messages are ever forwarded (AC-8).
package proxy

import (
	"bufio"
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"os/signal"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	"github.com/1337-llama/robust-mcp-bulwark/internal/audit"
	"github.com/1337-llama/robust-mcp-bulwark/internal/jsonrpc"
	"github.com/1337-llama/robust-mcp-bulwark/internal/mcprev"
	"github.com/1337-llama/robust-mcp-bulwark/internal/pipeline"
)

// Auditor is the audit writer the proxy records to.
type Auditor interface {
	Write(audit.Record) error
	MAC([]byte) string
}

type Options struct {
	Mode           string // learn | warn | enforce
	ServerID       string
	MaxMessage     int
	MaxDepth       int
	MaxOutstanding int
	Chain          pipeline.Chain
	Conn           *mcprev.Conn
	Audit          Auditor
	GracePeriod    time.Duration // each shutdown wait (AC-4: 5 s)
	Digest         string        // command_digest, or url_digest with Transport, for the start record
	ConfigDigest   string
	Version        string
	OnStart        func(pipeline.Gateway) // called once the server is running
	// Transport, when set, is used in place of a child process: it reads the
	// lines a child's stdin would get and writes what a child would print,
	// until stdin closes or ctx ends (spec 012: HTTP upstreams).
	Transport func(ctx context.Context, stdin io.Reader, stdout io.Writer) error
}

type Proxy struct {
	o        Options
	cmd      *exec.Cmd
	stop     func(os.Signal) // signals the child, or ends the Transport
	sess     pipeline.Session
	sessMu   sync.Mutex
	toChild  *lockedWriter
	toClient *lockedWriter
	stderr   io.Writer
	gone     chan struct{} // closed when writing to the client fails
	goneOnce sync.Once

	mu        sync.Mutex
	clientReq map[string]string // outstanding client requests: id -> method (AC-11)
	serverReq map[string]bool   // outstanding server requests, 2025-11-25 (AC-12)
	cancelled map[string]bool   // ids the client cancelled: late responses dropped quietly
	own       map[string]chan *jsonrpc.Message
	prefix    string
	counter   atomic.Uint64
}

type lockedWriter struct {
	mu sync.Mutex
	w  io.Writer
}

func (l *lockedWriter) line(b []byte) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	_, err := l.w.Write(append(b, '\n'))
	return err
}

func key(id *jsonrpc.Value) string { return string(jsonrpc.Serialize(id)) }

// Run starts argv and proxies until the child exits. It returns the child's
// exit code; err is set only when Bulwark itself failed (exit 70, AC-5).
func Run(ctx context.Context, o Options, argv []string, stdin io.Reader, stdout, stderr io.Writer) (int, error) {
	if o.GracePeriod == 0 {
		o.GracePeriod = 5 * time.Second
	}
	b := make([]byte, 16)
	if _, err := rand.Read(b); err != nil {
		return 70, err
	}
	p := &Proxy{o: o, sess: pipeline.Session{Mode: o.Mode}, toClient: &lockedWriter{w: stdout}, stderr: stderr,
		gone: make(chan struct{}), clientReq: map[string]string{}, serverReq: map[string]bool{}, cancelled: map[string]bool{},
		own: map[string]chan *jsonrpc.Message{}, prefix: "bulwark-" + hex.EncodeToString(b) + "-"}
	ignoreSIGPIPE()
	var (
		childIn io.WriteCloser
		outR    io.ReadCloser
		stop    func(os.Signal) // signals the child's process group
		exited  = make(chan error, 1)
	)
	if o.Transport != nil {
		tctx, tcancel := context.WithCancel(ctx)
		inR, inW := io.Pipe()
		oR, oW := io.Pipe()
		childIn, outR = inW, oR
		stop = func(os.Signal) { tcancel(); inR.Close() } // any signal ends the transport
		p.toChild = &lockedWriter{w: childIn}
		go func() { err := o.Transport(tctx, inR, oW); oW.Close(); tcancel(); exited <- err }()
	} else {
		p.cmd = exec.Command(argv[0], argv[1:]...) // no shell; environment inherited unchanged (AC-1)
		p.cmd.Stderr = stderr                      // byte-for-byte (AC-3)
		p.cmd.WaitDelay = time.Second              // if stderr is copied through a pipe a grandchild holds, Wait still returns
		ownGroup(p.cmd)
		in, err := p.cmd.StdinPipe()
		if err != nil {
			return 70, err
		}
		// The child's stdout is an os.Pipe we own, not StdoutPipe: Wait then returns
		// as soon as the child exits, even if a grandchild keeps the pipe open (AC-4).
		r, w, err := os.Pipe()
		if err != nil {
			return 70, err
		}
		p.cmd.Stdout = w
		if err := p.cmd.Start(); err != nil {
			return 70, err
		}
		w.Close()
		childIn, outR = in, r
		stop = func(s os.Signal) { signalGroup(p.cmd, s) }
		p.toChild = &lockedWriter{w: childIn}
		go func() { exited <- p.cmd.Wait() }()
	}
	p.stop = stop
	if o.OnStart != nil {
		o.OnStart(p)
	}
	digestKey := "command_digest"
	if o.Transport != nil {
		digestKey = "url_digest" // spec 012 AC-16
	}
	p.audit(audit.Record{Event: "start", Detail: map[string]any{"mode": o.Mode, digestKey: o.Digest, "config_digest": o.ConfigDigest, "version": o.Version}})

	sigs := make(chan os.Signal, 1)
	signal.Notify(sigs, termSignals...)
	defer signal.Stop(sigs)

	readDone := make(chan struct{})
	go func() { p.serverLoop(outR); close(readDone) }()
	clientDone := make(chan struct{})
	go func() { p.clientLoop(stdin); childIn.Close(); close(clientDone) }()

	var waitErr error
	select {
	case waitErr = <-exited:
	case <-clientDone: // AC-4: stdin closed; give the child time, then escalate
		waitErr = p.shutdown(exited)
	case <-p.gone: // the client's stdout is broken: same as a closed stdin
		childIn.Close()
		waitErr = p.shutdown(exited)
	case s := <-sigs: // AC-5a
		stop(s)
		waitErr = p.shutdown(exited)
	case <-ctx.Done():
		stop(sigTerm)
		waitErr = p.shutdown(exited)
	}
	// The child is gone. Let the reader drain what it already wrote, then make
	// sure nothing in its process group outlives the gateway.
	select {
	case <-readDone:
	case <-time.After(500 * time.Millisecond):
	}
	stop(sigKill)
	outR.Close()
	code := exitCode(waitErr)
	if o.Transport != nil && waitErr != nil { // not a process: any error is exit 1
		code = 1
	}
	p.audit(audit.Record{Event: "stop", Detail: map[string]any{"exit_code": code}})
	return code, nil
}

func (p *Proxy) shutdown(exited <-chan error) error {
	select {
	case err := <-exited:
		return err
	case <-time.After(p.o.GracePeriod):
	}
	p.stop(sigTerm)
	select {
	case err := <-exited:
		return err
	case <-time.After(p.o.GracePeriod):
	}
	p.stop(sigKill)
	return <-exited
}

// audit writes a record; in enforce mode a failure is reported so the caller
// blocks (AC-24). In learn/warn it only warns.
func (p *Proxy) audit(r audit.Record) bool {
	if p.o.Audit == nil {
		return true
	}
	r.ServerID = p.o.ServerID
	if err := p.o.Audit.Write(r); err != nil {
		fmt.Fprintln(p.stderr, "bulwark: audit_error:", err)
		return p.o.Mode != "enforce"
	}
	return true
}

// runChain runs the chain on a copy of the session, so no lock is held while an
// interceptor waits (a gateway-originated re-check waits on the server loop).
// Only the revision a client message is assigned is written back.
func (p *Proxy) runChain(m *jsonrpc.Message, d pipeline.Direction, method string) (pipeline.Result, pipeline.Session) {
	p.sessMu.Lock()
	s := p.sess
	p.sessMu.Unlock()
	s.Method = method
	res := p.o.Chain.Run(context.Background(), m, d, &s)
	if d == pipeline.ClientToServer {
		p.sessMu.Lock()
		p.sess.Revision = s.Revision
		p.sessMu.Unlock()
	}
	return res, s
}

func (p *Proxy) revision() string {
	p.sessMu.Lock()
	defer p.sessMu.Unlock()
	return p.sess.Revision
}

func (p *Proxy) reply(w *lockedWriter, id *jsonrpc.Value, code int, msg string) {
	p.write(w, jsonrpc.ErrorResponse(id, code, msg, nil))
}

// write sends a line; a failure writing to the client means the client is gone.
func (p *Proxy) write(w *lockedWriter, b []byte) {
	if err := w.line(b); err != nil && w == p.toClient {
		p.goneOnce.Do(func() { close(p.gone) })
	}
}

func (p *Proxy) record(event string, m *jsonrpc.Message, dir string, res *pipeline.Result, reason string) bool {
	return p.recordDetail(event, m, dir, res, reason, nil)
}

func (p *Proxy) recordDetail(event string, m *jsonrpc.Message, dir string, res *pipeline.Result, reason string, detail map[string]any) bool {
	r := audit.Record{Event: event, Direction: dir, Revision: p.revision(), Reason: reason, Detail: detail}
	if m != nil {
		r.Method = m.Method
		if m.ID != nil {
			r.JSONRPCID = jsonrpc.Serialize(m.ID)
		}
		if args := m.Root.Get("params").Get("arguments"); args != nil && p.o.Audit != nil {
			b := jsonrpc.Serialize(args)
			r.ArgsMAC, r.ArgsBytes = p.o.Audit.MAC(b), len(b)
		}
	}
	if res != nil {
		r.Controls = res.Controls
		for _, f := range res.Findings {
			b, _ := jsonMarshal(f)
			r.Findings = append(r.Findings, b)
		}
		r.Decision = map[pipeline.Verdict]string{pipeline.Forward: "forward", pipeline.Modify: "modify", pipeline.Block: "block"}[res.Verdict]
	}
	return p.audit(r)
}

// clientLoop handles client -> server lines.
func (p *Proxy) clientLoop(r io.Reader) {
	br := bufio.NewReaderSize(r, 64*1024)
	for {
		line, err := jsonrpc.ReadLine(br, p.o.MaxMessage)
		if err == jsonrpc.ErrTooLong { // AC-10: the id was not kept
			p.record("limit_exceeded", nil, "c2s", nil, "message size")
			p.reply(p.toClient, nil, jsonrpc.CodeLimit, "Message too large")
			continue
		}
		if err != nil {
			return
		}
		p.fromClient(line)
	}
}

func (p *Proxy) fromClient(line []byte) {
	m, err := jsonrpc.Parse(line, p.o.MaxDepth)
	if err != nil { // AC-7: route the error with the lenient scan only
		var je *jsonrpc.Error
		errors.As(err, &je)
		kind, id := jsonrpc.RouteScan(line)
		event := "protocol_violation"
		if je.Code == jsonrpc.CodeLimit {
			event = "limit_exceeded"
		}
		p.record(event, nil, "c2s", nil, je.Msg)
		switch kind {
		case jsonrpc.Notification:
		case jsonrpc.Response: // a reply to a 2025-11-25 server request
			if id != nil && p.takeServerReq(key(id)) {
				p.reply(p.toChild, id, jsonrpc.CodeInternal, "client protocol violation")
			}
		default:
			p.reply(p.toClient, id, je.Code, je.Msg)
		}
		return
	}
	if m.Kind == jsonrpc.Response {
		if !p.takeServerReq(key(m.ID)) { // AC-12: unknown id dropped
			p.record("protocol_violation", m, "c2s", nil, "response to no outstanding server request")
			return
		}
	}
	if m.Kind == jsonrpc.Notification && m.Method == "notifications/cancelled" {
		// The cancelled request will get no response; free its slot, and drop a
		// late response quietly rather than as a violation.
		if id := m.Root.Get("params").Get("requestId"); id != nil {
			p.mu.Lock()
			if _, ok := p.clientReq[key(id)]; ok {
				delete(p.clientReq, key(id))
				if len(p.cancelled) >= p.o.MaxOutstanding {
					p.cancelled = map[string]bool{}
				}
				p.cancelled[key(id)] = true
			}
			p.mu.Unlock()
		}
	}
	if m.Kind == jsonrpc.Request {
		p.mu.Lock()
		full := len(p.clientReq) >= p.o.MaxOutstanding
		if !full {
			p.clientReq[key(m.ID)] = m.Method
		}
		p.mu.Unlock()
		if full { // AC-14
			p.record("limit_exceeded", m, "c2s", nil, "outstanding requests")
			p.reply(p.toClient, m.ID, jsonrpc.CodeLimit, "Too many outstanding requests")
			return
		}
	}
	res, sess := p.runChain(m, pipeline.ClientToServer, m.Method)
	ok := p.recordDetail("call_decision", m, "c2s", &res, errString(res.Err), sess.Detail)
	if res.Verdict == pipeline.Block || !ok {
		var reply *jsonrpc.Message
		if res.Verdict == pipeline.Block {
			reply = res.Msg // a blocking control's own reply; never the forwarded message itself
		}
		p.blockedFromClient(m, reply, ok)
		return
	}
	p.write(p.toChild, jsonrpc.Serialize(res.Msg.Root))
}

// blockedFromClient tells the right party about a blocked client message (AC-26a).
func (p *Proxy) blockedFromClient(m *jsonrpc.Message, reply *jsonrpc.Message, audited bool) {
	switch m.Kind {
	case jsonrpc.Request:
		p.mu.Lock()
		delete(p.clientReq, key(m.ID))
		p.mu.Unlock()
		switch {
		case !audited && m.Method == "tools/call": // AC-24
			p.write(p.toClient, blockedToolResult(m.ID, "Blocked by MCP Bulwark (audit log unavailable)", p.revision() == mcprev.Rev2026))
		case reply != nil:
			p.write(p.toClient, jsonrpc.Serialize(reply.Root))
		default:
			p.reply(p.toClient, m.ID, jsonrpc.CodeInternal, "Blocked by MCP Bulwark")
		}
	case jsonrpc.Response: // the server's request gets an error instead
		p.reply(p.toChild, m.ID, jsonrpc.CodeInternal, "Blocked by MCP Bulwark")
	}
}

func (p *Proxy) takeServerReq(k string) bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	ok := p.serverReq[k]
	delete(p.serverReq, k)
	return ok
}

// serverLoop handles server -> client lines.
func (p *Proxy) serverLoop(r io.Reader) {
	br := bufio.NewReaderSize(r, 64*1024)
	for {
		line, err := jsonrpc.ReadLine(br, p.o.MaxMessage)
		if err == jsonrpc.ErrTooLong {
			p.record("limit_exceeded", nil, "s2c", nil, "message size")
			continue
		}
		if err != nil {
			return
		}
		p.fromServer(line)
	}
}

func (p *Proxy) fromServer(line []byte) {
	m, err := jsonrpc.Parse(line, p.o.MaxDepth)
	if err != nil {
		kind, id := jsonrpc.RouteScan(line)
		p.record("protocol_violation", nil, "s2c", nil, err.Error())
		if kind == jsonrpc.Response && id != nil && p.takeClientReq(key(id)) {
			p.reply(p.toClient, id, jsonrpc.CodeInternal, "upstream protocol violation")
		}
		return
	}
	switch m.Kind {
	case jsonrpc.Response:
		k := key(m.ID)
		if m.ID.Kind == jsonrpc.String && len(m.ID.Str) > len(p.prefix) && m.ID.Str[:len(p.prefix)] == p.prefix {
			if !p.deliverOwn(k, m) { // AC-13: never forwarded
				p.record("protocol_violation", m, "s2c", nil, "response to no gateway request")
			}
			return
		}
		method, ok := p.clientMethod(k)
		if !ok { // AC-11
			p.mu.Lock()
			late := p.cancelled[k]
			delete(p.cancelled, k)
			p.mu.Unlock()
			if !late {
				p.record("protocol_violation", m, "s2c", nil, "response to no outstanding request")
			}
			return
		}
		p.o.Conn.Response(m)
		if res := m.Root.Get("result"); res != nil && mcprev.InputRequiredViolation(p.revision(), method, res) { // AC-19
			p.record("protocol_violation", m, "s2c", nil, "input_required outside tools/call, prompts/get, resources/read")
			if p.o.Mode == "enforce" {
				p.takeClientReq(k)
				p.reply(p.toClient, m.ID, jsonrpc.CodeInternal, "upstream protocol violation")
				return
			}
		}
	case jsonrpc.Request:
		if mcprev.ServerRequestViolation(p.revision()) { // AC-18
			p.record("protocol_violation", m, "s2c", nil, "server request under 2026-07-28")
			if p.o.Mode == "enforce" {
				p.reply(p.toChild, m.ID, jsonrpc.CodeMethodNotFound, "Method not found")
				return
			}
		}
		p.mu.Lock()
		full := len(p.serverReq) >= p.o.MaxOutstanding
		if !full {
			p.serverReq[key(m.ID)] = true
		}
		p.mu.Unlock()
		if full { // AC-14 applies to server requests too
			p.record("limit_exceeded", m, "s2c", nil, "outstanding server requests")
			p.reply(p.toChild, m.ID, jsonrpc.CodeLimit, "Too many outstanding requests")
			return
		}
	}
	method := m.Method
	if m.Kind == jsonrpc.Response {
		method, _ = p.clientMethod(key(m.ID))
	}
	res, sess := p.runChain(m, pipeline.ServerToClient, method)
	event := map[string]string{"tools/list": "tools_list", "initialize": "metadata", "server/discover": "metadata"}[method]
	if event == "" || m.Kind != jsonrpc.Response {
		event = "call_decision"
	}
	ok := p.recordDetail(event, m, "s2c", &res, errString(res.Err), sess.Detail)
	if m.Kind == jsonrpc.Response {
		p.takeClientReq(key(m.ID))
	}
	if res.Verdict == pipeline.Block || !ok {
		switch m.Kind {
		case jsonrpc.Response:
			p.reply(p.toClient, m.ID, jsonrpc.CodeInternal, "Blocked by MCP Bulwark")
		case jsonrpc.Request:
			p.takeServerReq(key(m.ID))
			p.reply(p.toChild, m.ID, jsonrpc.CodeInternal, "Blocked by MCP Bulwark")
		}
		return
	}
	p.write(p.toClient, jsonrpc.Serialize(res.Msg.Root))
}

func (p *Proxy) clientMethod(k string) (string, bool) {
	p.mu.Lock()
	defer p.mu.Unlock()
	m, ok := p.clientReq[k]
	return m, ok
}

func (p *Proxy) takeClientReq(k string) bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	_, ok := p.clientReq[k]
	delete(p.clientReq, k)
	return ok
}

// Request sends a gateway-originated request to the server and waits for its
// response, which is never forwarded to the client (AC-13; used by spec 003).
// It must not be called from the server-to-client path (an interceptor or a
// callback run by serverLoop): that goroutine delivers the answer, so it would deadlock.
func (p *Proxy) Request(ctx context.Context, method string, params *jsonrpc.Value) (*jsonrpc.Message, error) {
	id := &jsonrpc.Value{Kind: jsonrpc.String, Str: p.prefix + strconv.FormatUint(p.counter.Add(1), 10)}
	ch := make(chan *jsonrpc.Message, 1)
	p.mu.Lock()
	p.own[key(id)] = ch
	p.mu.Unlock()
	msg := &jsonrpc.Value{Kind: jsonrpc.Object, Members: []jsonrpc.Member{
		{Name: "jsonrpc", Value: &jsonrpc.Value{Kind: jsonrpc.String, Str: "2.0"}}, {Name: "id", Value: id},
		{Name: "method", Value: &jsonrpc.Value{Kind: jsonrpc.String, Str: method}}}}
	if params != nil {
		msg.Members = append(msg.Members, jsonrpc.Member{Name: "params", Value: params})
	}
	if err := p.toChild.line(jsonrpc.Serialize(msg)); err != nil {
		p.mu.Lock()
		delete(p.own, key(id))
		p.mu.Unlock()
		return nil, err
	}
	select {
	case m := <-ch:
		return m, nil
	case <-ctx.Done():
		p.mu.Lock()
		delete(p.own, key(id))
		p.mu.Unlock()
		return nil, ctx.Err()
	}
}

// Notify sends a gateway-originated notification to the client.
func (p *Proxy) Notify(line []byte) { p.write(p.toClient, line) }

func (p *Proxy) deliverOwn(k string, m *jsonrpc.Message) bool {
	p.mu.Lock()
	ch := p.own[k]
	delete(p.own, k)
	p.mu.Unlock()
	if ch != nil {
		ch <- m
	}
	return ch != nil
}

func errString(err error) string {
	if err != nil {
		return err.Error()
	}
	return ""
}
