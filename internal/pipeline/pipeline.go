// Package pipeline runs every message through an ordered chain of
// interceptors (DESIGN.md §5.1). A panicking or failing interceptor blocks the
// message: the pipeline fails closed (spec 002 AC-26, NFR-005).
package pipeline

import (
	"context"
	"fmt"

	"github.com/1337-llama/robust-mcp-bulwark/internal/broker"
	"github.com/1337-llama/robust-mcp-bulwark/internal/jsonrpc"
)

type Direction int

const (
	ClientToServer Direction = iota
	ServerToClient
)

type Verdict int

const (
	Forward Verdict = iota
	Modify
	Block
)

// Finding is one observation for the audit record (DESIGN.md §6.5).
type Finding struct {
	Analyzer string `json:"analyzer"`
	Rule     string `json:"rule"`
	Severity string `json:"severity"`
	Location string `json:"location,omitempty"`
	Channel  string `json:"channel,omitempty"`
	Excerpt  string `json:"excerpt,omitempty"`
}

// Gateway is what the proxy offers interceptors for gateway-originated traffic.
type Gateway interface {
	// Request sends a request to the server and waits for its response, which is
	// never forwarded. Never call it from the server-to-client path.
	Request(ctx context.Context, method string, params *jsonrpc.Value) (*jsonrpc.Message, error)
	Notify(line []byte) // sends a notification to the client
}

// Session is the per-connection state interceptors may read.
type Session struct {
	Mode     string // learn | warn | enforce
	Revision string
	Method   string         // the request's method; for a response, the method it answers
	Detail   map[string]any // extra fields for this message's audit record
	Ask      []string       // policy IDs of an ask the broker will put to the user (spec 011 AC-2)
	Approval []string       // policy IDs an accepted broker retry signed (AC-11)
	Cover    *broker.Cover  // the approval this call goes upstream under (AC-13)
}

type Interceptor interface {
	Name() string
	Match(m *jsonrpc.Message, d Direction, s *Session) bool
	// Handle returns the verdict, the replacement message for Modify (or the
	// error response to send for Block, if any), findings, and control IDs.
	Handle(ctx context.Context, m *jsonrpc.Message, d Direction, s *Session) (Verdict, *jsonrpc.Message, []Finding, []string, error)
}

type Result struct {
	Verdict  Verdict
	Msg      *jsonrpc.Message // the message to forward, or the reply for a block
	Findings []Finding
	Controls []string
	Err      error // set when an interceptor failed; the message is blocked
}

type Chain []Interceptor

// Run passes m through every matching interceptor in order. Modify replaces
// the message for later interceptors; the first Block stops the chain.
func (c Chain) Run(ctx context.Context, m *jsonrpc.Message, d Direction, s *Session) (res Result) {
	res.Msg = m
	for _, ic := range c {
		v, out, f, controls, err := safeHandle(ctx, ic, res.Msg, d, s)
		res.Findings = append(res.Findings, f...)
		res.Controls = append(res.Controls, controls...)
		if err != nil {
			res.Verdict, res.Msg, res.Err = Block, nil, fmt.Errorf("%s: %w", ic.Name(), err)
			return res
		}
		switch v {
		case Forward:
		case Modify:
			if out == nil {
				res.Verdict, res.Msg, res.Err = Block, nil, fmt.Errorf("%s: Modify without a message", ic.Name())
				return res
			}
			res.Verdict, res.Msg = Modify, out
		case Block:
			res.Verdict, res.Msg = Block, out
			return res
		default: // fail closed on anything unexpected
			res.Verdict, res.Msg, res.Err = Block, nil, fmt.Errorf("%s: unknown verdict %d", ic.Name(), v)
			return res
		}
	}
	if d == ClientToServer && s.Ask != nil { // an ask nobody answered must never reach the server (spec 011): fail closed
		res.Verdict, res.Msg, res.Err = Block, nil, fmt.Errorf("broker: the ask of %v was not answered", s.Ask)
	}
	return res
}

func safeHandle(ctx context.Context, ic Interceptor, m *jsonrpc.Message, d Direction, s *Session) (v Verdict, out *jsonrpc.Message, f []Finding, controls []string, err error) {
	defer func() {
		if r := recover(); r != nil {
			v, out, err = Block, nil, fmt.Errorf("panic: %v", r)
		}
	}()
	if !ic.Match(m, d, s) { // Match runs under the same recover (AC-26)
		return Forward, m, nil, nil, nil
	}
	return ic.Handle(ctx, m, d, s)
}
