package httpup

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"sync"
	"time"

	"github.com/1337-llama/robust-mcp-bulwark/internal/jsonrpc"
)

// Config is one Streamable HTTP server (spec 012 AC-1, AC-11, AC-14).
type Config struct {
	URL                            *url.URL // validated by config: https, or http to a loopback IP
	Token                          string   // "" for none
	Connect, Header, Idle, Request time.Duration
	MaxMessage, MaxDepth           int
	NotifyPerSecond                int
	Audit                          func(event string, detail map[string]any) // http.* and limit_exceeded records
	Now                            func() time.Time
}

// ListenClosed is the error message for a listen stream that closed after its
// acknowledgment; the router ends the whole client listen on it (AC-12, decision 62).
const ListenClosed = "upstream HTTP listen stream closed"

var (
	errCancelled      = errors.New("cancelled by the client")
	errIdleTimeout    = errors.New("idle")
	errRequestTimeout = errors.New("request")
)

// Run behaves like a child process on stdin and stdout until stdin closes
// (spec 012 plan): each request line is one POST, and the lines written back
// are what the server answered. It is the only gateway file that imports net
// or net/http (spec 002 AC-32, spec 012 AC-13).
func Run(ctx context.Context, c Config, stdin io.Reader, stdout io.Writer) error {
	if c.Now == nil {
		c.Now = time.Now
	}
	client := newClient(c)
	var (
		mu       sync.Mutex
		inflight = map[string]*open{}   // a pointer per request, so a reused ID can't delete another's
		tools    = map[string][]Param{} // from the server's latest tools/list (AC-4)
		wg       sync.WaitGroup
	)
	write := func(b []byte) {
		mu.Lock()
		defer mu.Unlock()
		stdout.Write(append(append([]byte(nil), b...), '\n'))
	}
	br := bufio.NewReader(stdin)
	for {
		line, err := jsonrpc.ReadLine(br, c.MaxMessage)
		if err != nil {
			break
		}
		m, err := jsonrpc.Parse(line, c.MaxDepth)
		if err != nil {
			continue // the proxy only writes lines it parsed
		}
		switch m.Kind {
		case jsonrpc.Notification: // never POSTed (AC-7)
			if m.Method == "notifications/cancelled" {
				if id := m.Root.Get("params").Get("requestId"); id != nil {
					mu.Lock()
					if cancel := inflight[string(jsonrpc.Serialize(id))]; cancel != nil {
						cancel.cancel(errCancelled) // closing the response stream is cancellation on this transport
					}
					mu.Unlock()
				}
			}
		case jsonrpc.Request:
			key := string(jsonrpc.Serialize(m.ID))
			rctx, cancel := context.WithCancelCause(ctx)
			own := &open{cancel: cancel, listen: m.Method == "subscriptions/listen"}
			mu.Lock()
			inflight[key] = own
			snapshot := tools
			mu.Unlock()
			wg.Add(1)
			go func() {
				defer wg.Done()
				post(rctx, cancel, client, c, m, line, snapshot, write, func(params map[string][]Param) {
					mu.Lock()
					next := map[string][]Param{}
					for k, v := range tools {
						next[k] = v
					}
					for k, v := range params {
						next[k] = v
					}
					tools = next
					mu.Unlock()
				})
				mu.Lock()
				if inflight[key] == own {
					delete(inflight, key)
				}
				mu.Unlock()
				cancel(nil)
			}()
		}
	}
	// stdin closed. Other requests end on their own or by their timeouts, as
	// a child's would within the proxy's grace period; a listen stream never
	// does, so it is dropped and sends nothing more.
	mu.Lock()
	for _, o := range inflight {
		if o.listen {
			o.cancel(errCancelled)
		}
	}
	mu.Unlock()
	wg.Wait()
	return nil
}

type open struct {
	cancel context.CancelCauseFunc
	listen bool
}

func newClient(c Config) *http.Client {
	port := c.URL.Port()
	if port == "" {
		port = map[string]string{"https": "443", "http": "80"}[c.URL.Scheme]
	}
	want := net.JoinHostPort(c.URL.Hostname(), port)
	d := &net.Dialer{Timeout: c.Connect, KeepAlive: 30 * time.Second} // TCP keep-alive finds a dead peer on a quiet listen stream
	return &http.Client{
		Transport: &http.Transport{
			Proxy: nil, // HTTP_PROXY, HTTPS_PROXY and NO_PROXY are ignored (AC-13)
			DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
				if addr != want { // only the configured host and port, ever
					return nil, fmt.Errorf("refusing to connect to %s", addr)
				}
				return d.DialContext(ctx, network, addr)
			},
			TLSHandshakeTimeout:   c.Connect,
			ResponseHeaderTimeout: c.Header,
			DisableCompression:    true, // Accept-Encoding: identity is set by hand
			ForceAttemptHTTP2:     true,
		}, // TLS uses the system roots; there is no option to skip verification
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }, // a 3xx is only a status (AC-10)
	}
}

// post sends one request and writes its answer, or the gateway error that ends it.
func post(ctx context.Context, cancelWith context.CancelCauseFunc, client *http.Client, c Config, m *jsonrpc.Message, body []byte, tools map[string][]Param, write func([]byte), learn func(map[string][]Param)) {
	listen := m.Method == "subscriptions/listen"
	audit := func(e string, d map[string]any) {
		if c.Audit != nil {
			c.Audit(e, d)
		}
	}
	fail := func(code int, msg, event string, d map[string]any) {
		if context.Cause(ctx) == errCancelled {
			return // the client gave up on it: nothing more is sent (AC-7)
		}
		audit(event, d)
		write(jsonrpc.ErrorResponse(m.ID, code, msg, nil))
	}
	h, err := Headers(body, tools)
	if err != nil {
		fail(-32602, "Invalid params: "+err.Error(), "http.header_value", map[string]any{"reason": err.Error()})
		return
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.URL.String(), bytes.NewReader(body))
	if err != nil {
		fail(jsonrpc.CodeInternal, "upstream HTTP request failed", "http.error", map[string]any{"reason": "request"})
		return
	}
	req.Header["Content-Type"] = []string{"application/json"}
	req.Header["Accept"] = []string{"application/json, text/event-stream"}
	req.Header["Accept-Encoding"] = []string{"identity"}
	for k, v := range h {
		req.Header[k] = []string{v}
	}
	if c.Token != "" {
		req.Header["Authorization"] = []string{"Bearer " + c.Token}
	}
	timers := []*time.Timer{}
	defer func() {
		for _, t := range timers {
			t.Stop()
		}
	}()
	if !listen && c.Request > 0 { // the whole request stream; comments don't extend it (AC-11)
		timers = append(timers, time.AfterFunc(c.Request, func() { cancelWith(errRequestTimeout) }))
	}
	timedOut := func(which string) {
		fail(jsonrpc.CodeInternal, "upstream HTTP timeout ("+which+")", "http.timeout", map[string]any{"timeout": which})
	}
	resp, err := client.Do(req)
	if err != nil {
		var ne net.Error
		switch cause := context.Cause(ctx); {
		case cause == errRequestTimeout:
			timedOut("request")
		case errors.As(err, &ne) && ne.Timeout():
			timedOut("connect or response headers")
		case cause == errCancelled:
		default:
			fail(jsonrpc.CodeInternal, "upstream HTTP request failed", "http.error", map[string]any{"reason": "connection"})
		}
		return
	}
	defer resp.Body.Close()
	activity := func() {}
	if !listen && c.Idle > 0 { // between SSE events; comment lines reset it (AC-11)
		idle := time.AfterFunc(c.Idle, func() { cancelWith(errIdleTimeout) })
		timers = append(timers, idle)
		activity = func() { idle.Reset(c.Idle) }
	}
	acked := false // a listen stream's first message is its acknowledgment
	s := &stream{req: m, listen: listen, max: c.MaxMessage, depth: c.MaxDepth, perSecond: c.NotifyPerSecond, now: c.Now, audit: audit,
		emit: func(b []byte) {
			if context.Cause(ctx) == errCancelled {
				return // a late message for a cancelled request is dropped (AC-7)
			}
			acked = true
			if m.Method == "tools/list" {
				b = filterListing(b, c.MaxDepth, learn, audit)
			}
			write(b)
		}}
	f := s.handle(resp.StatusCode, resp.Header.Get("Content-Type"), resp.Header.Get("Content-Encoding"), resp.Body, activity)
	switch cause := context.Cause(ctx); {
	case f == nil:
	case cause == errCancelled:
	case cause == errIdleTimeout:
		timedOut("idle")
	case cause == errRequestTimeout:
		timedOut("request")
	case listen && acked: // AC-12: closed or failed after the acknowledgment ends the whole client listen
		if f.event != "http.status" { // a limit or a broken stream keeps its own record too
			audit(f.event, f.detail)
		}
		fail(jsonrpc.CodeInternal, ListenClosed, "http.listen_closed", map[string]any{"status": resp.StatusCode})
	default:
		s.end(f)
	}
}

// filterListing drops tools with invalid x-mcp-header annotations from a
// tools/list result and keeps the rest's annotations (AC-4, AC-6).
func filterListing(b []byte, depth int, learn func(map[string][]Param), audit func(string, map[string]any)) []byte {
	m, err := jsonrpc.Parse(b, depth)
	if err != nil || m.Root.Get("result") == nil {
		return b
	}
	params, dropped := FilterTools(m.Root.Get("result"))
	for _, d := range dropped {
		audit("http.invalid_header_tool", map[string]any{"tool": d.Tool, "reason": d.Reason})
	}
	learn(params)
	return jsonrpc.Serialize(m.Root)
}
