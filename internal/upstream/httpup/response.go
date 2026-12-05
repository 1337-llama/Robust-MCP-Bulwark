package httpup

import (
	"bufio"
	"bytes"
	"fmt"
	"io"
	"mime"
	"time"

	"github.com/1337-llama/robust-mcp-bulwark/internal/jsonrpc"
)

// stream handles one POST's response (spec 012 AC-8 to AC-10, AC-12): it
// writes the lines a child process would print, through emit, and the
// http.* and limit_exceeded records through audit.
type stream struct {
	req                   *jsonrpc.Message
	listen                bool // subscriptions/listen: long-lived, no whole-response limit
	max, depth, perSecond int
	now                   func() time.Time
	emit                  func([]byte)
	audit                 func(event string, detail map[string]any)

	window time.Time
	count  int
}

// failure ends a request with a gateway error for the client.
type failure struct {
	code   int
	msg    string
	event  string
	detail map[string]any
}

func limit(reason string) *failure {
	return &failure{jsonrpc.CodeLimit, "upstream HTTP response limit: " + reason, "limit_exceeded", map[string]any{"reason": reason}}
}

func status(code int, msg string) *failure {
	return &failure{jsonrpc.CodeInternal, msg, "http.status", map[string]any{"status": code}}
}

// end writes f's record and its error response for the request.
func (s *stream) end(f *failure) {
	s.audit(f.event, f.detail)
	s.emit(jsonrpc.ErrorResponse(s.req.ID, f.code, f.msg, nil))
}

// read handles a response; it returns once the request's response has been
// delivered or the request has ended with a gateway error.
func (s *stream) read(code int, ctype, encoding string, body io.Reader, onActivity func()) {
	if f := s.handle(code, ctype, encoding, body, onActivity); f != nil {
		s.end(f)
	}
}

func (s *stream) handle(code int, ctype, encoding string, body io.Reader, onActivity func()) *failure {
	if encoding != "" && encoding != "identity" {
		return limit("Content-Encoding " + encoding)
	}
	media, _, _ := mime.ParseMediaType(ctype)
	switch {
	case code/100 == 2 && media == "text/event-stream":
		r := &sseReader{r: bufio.NewReader(body), max: s.max}
		if !s.listen {
			r.maxTotal = s.max
		}
		for {
			data, err := r.next(onActivity)
			switch {
			case err == errLimit:
				return limit("message size")
			case err == errTotal:
				return limit("response size")
			case err != nil:
				return status(code, fmt.Sprintf("upstream HTTP %d without the response", code))
			}
			done, f := s.message(data)
			if f != nil || done {
				return f
			}
		}
	case code/100 == 2 && media == "application/json", code == 400, code == 404:
		b, _ := io.ReadAll(io.LimitReader(body, int64(s.max)+1))
		if len(b) > s.max {
			if code/100 == 2 {
				return limit("message size")
			}
			return status(code, fmt.Sprintf("upstream HTTP %d", code))
		}
		m, err := jsonrpc.Parse(bytes.TrimSpace(b), s.depth)
		if code/100 != 2 { // a JSON-RPC error for this request passes; anything else is the status
			if err == nil && m.Kind == jsonrpc.Response && s.ours(m) && m.Root.Get("error") != nil {
				s.emit(jsonrpc.Serialize(m.Root))
				return nil
			}
			return status(code, fmt.Sprintf("upstream HTTP %d", code))
		}
		if err == nil && m.Kind == jsonrpc.Response && s.ours(m) {
			s.emit(jsonrpc.Serialize(m.Root))
			return nil
		}
		s.unexpected(m, err)
		return status(code, fmt.Sprintf("upstream HTTP %d without the response", code))
	case code/100 == 2:
		return status(code, fmt.Sprintf("upstream HTTP %d with content type %s", code, media))
	}
	return status(code, fmt.Sprintf("upstream HTTP %d", code)) // a redirect included: never followed (AC-10, AC-13)
}

func (s *stream) ours(m *jsonrpc.Message) bool {
	return bytes.Equal(jsonrpc.Serialize(m.ID), jsonrpc.Serialize(s.req.ID))
}

func (s *stream) unexpected(m *jsonrpc.Message, err error) {
	d := map[string]any{}
	if err != nil {
		d["reason"] = "not a JSON-RPC message"
	} else {
		d["method"] = m.Method
	}
	s.audit("http.unexpected_message", d)
}

// message delivers one SSE event's message, or drops a stray one (AC-8, AC-12).
func (s *stream) message(data []byte) (done bool, f *failure) {
	m, err := jsonrpc.Parse(data, s.depth)
	if err != nil {
		s.unexpected(nil, err)
		return false, nil
	}
	switch m.Kind {
	case jsonrpc.Response:
		if s.ours(m) {
			s.emit(jsonrpc.Serialize(m.Root))
			return true, nil
		}
	case jsonrpc.Notification:
		now := s.now()
		if now.Sub(s.window) >= time.Second {
			s.window, s.count = now, 0
		}
		if s.count++; s.count > s.perSecond {
			return false, limit("notification rate")
		}
		scoped := m.Method == "notifications/progress" || m.Method == "notifications/message" // request-scoped
		want, got := s.req.Root.Get("params").Get("_meta").Get("progressToken"), m.Root.Get("params").Get("progressToken")
		related := m.Method == "notifications/message" ||
			(m.Method == "notifications/progress" && want != nil && got != nil && bytes.Equal(jsonrpc.Serialize(got), jsonrpc.Serialize(want)))
		if (s.listen && !scoped) || (!s.listen && related) {
			s.emit(jsonrpc.Serialize(m.Root))
			return false, nil
		}
	}
	s.unexpected(m, nil)
	return false, nil
}
