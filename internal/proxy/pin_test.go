package proxy

import (
	"bufio"
	"bytes"
	"context"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/1337-llama/robust-mcp-bulwark/internal/audit"
	"github.com/1337-llama/robust-mcp-bulwark/internal/jsonrpc"
	"github.com/1337-llama/robust-mcp-bulwark/internal/mcprev"
	"github.com/1337-llama/robust-mcp-bulwark/internal/pipeline"
	"github.com/1337-llama/robust-mcp-bulwark/internal/registry"
)

type memAudit struct {
	mu   sync.Mutex
	recs []audit.Record
}

func (a *memAudit) Write(r audit.Record) error {
	a.mu.Lock()
	a.recs = append(a.recs, r)
	a.mu.Unlock()
	return nil
}
func (a *memAudit) MAC([]byte) string { return "hmac-sha256:x" }

func (a *memAudit) controls(event string) []string {
	a.mu.Lock()
	defer a.mu.Unlock()
	var out []string
	for _, r := range a.recs {
		if r.Event == event {
			out = append(out, r.Controls...)
		}
	}
	return out
}

// pinned runs the proxy with the pinning chain against fakeupstream.
func pinned(t *testing.T, fake, mode, store string) (*run, *memAudit) {
	t.Setenv("FAKE", fake)
	ir, iw := io.Pipe()
	or, ow := io.Pipe()
	r := &run{in: iw, out: bufio.NewScanner(or), stderr: &bytes.Buffer{}, done: make(chan int, 1)}
	a := &memAudit{}
	conn := &mcprev.Conn{}
	pins := &pipeline.Pins{Store: registry.Store{Path: store}, ServerID: "t", CommandDigest: "sha256:c", Now: time.Now, MaxAge: time.Hour, MinAge: time.Minute}
	o := Options{Mode: mode, ServerID: "t", MaxMessage: 1 << 16, MaxDepth: 64, MaxOutstanding: 8, Conn: conn, Audit: a,
		Chain: pipeline.Chain{pipeline.Revision{Conn: conn}, pins}, GracePeriod: 200 * time.Millisecond, OnStart: pins.Attach}
	go func() {
		code, err := Run(context.Background(), o, []string{fakeBin}, ir, ow, io.Discard)
		if err != nil {
			t.Error(err)
		}
		ow.Close()
		r.done <- code
	}()
	return r, a
}

func toolNames(m *jsonrpc.Message) string {
	var n []string
	for _, e := range m.Root.Get("result").Get("tools").Elems {
		n = append(n, e.Get("name").Str)
	}
	return strings.Join(n, ",")
}

// Verifies: FR-021, FR-022 (spec 003 AC-7, AC-10 to AC-12, AC-15 through the proxy: learn pins, warn forwards with controls, enforce filters and refuses; the store changes only in learn)
func TestPinningThroughProxy(t *testing.T) {
	store := filepath.Join(t.TempDir(), "pins", "t.json")
	list := `{"jsonrpc":"2.0","id":1,"method":"tools/list","params":{` + meta + `}}`
	callB := `{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"b","arguments":{},` + meta + `}}`
	callA := `{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"a","arguments":{},` + meta + `}}`

	r, _ := pinned(t, "tools=1", "learn", store)
	r.send(list)
	if got := toolNames(r.recv(t)); got != "a,b" {
		t.Fatalf("learn: %q", got)
	}
	r.in.Close()
	<-r.done
	approved, err := os.ReadFile(store)
	if err != nil || !strings.Contains(string(approved), `"status": "approved"`) {
		t.Fatalf("learn did not pin: %v %s", err, approved)
	}

	r, a := pinned(t, "tools=2", "warn", store)
	r.send(list)
	if got := toolNames(r.recv(t)); got != "a,b" {
		t.Fatalf("warn must forward everything: %q", got)
	}
	r.in.Close()
	<-r.done
	if c := a.controls("tools_list"); !slices.Contains(c, "pin:changed") {
		t.Fatalf("warn tools_list controls %v", c)
	}

	r, a = pinned(t, "tools=2", "enforce", store)
	r.send(list)
	if got := toolNames(r.recv(t)); got != "a" {
		t.Fatalf("enforce must hide the changed tool: %q", got)
	}
	r.send(callB)
	if m := r.recv(t); string(jsonrpc.Serialize(m.Root)) != `{"jsonrpc":"2.0","id":2,"error":{"code":-32602,"message":"Unknown tool: b"}}` {
		t.Fatalf("hidden call: %s", jsonrpc.Serialize(m.Root))
	}
	r.send(callA)
	if m := r.recv(t); m.Root.Get("result") == nil {
		t.Fatalf("approved call: %s", jsonrpc.Serialize(m.Root))
	}
	r.in.Close()
	<-r.done
	a.mu.Lock()
	var methods []string
	for _, rec := range a.recs {
		methods = append(methods, rec.Event+":"+rec.Method)
	}
	a.mu.Unlock()
	if !slices.Contains(methods, "tools_list:") || !slices.Contains(methods, "call_decision:tools/call") {
		t.Errorf("records %v", methods)
	}
	if c := a.controls("call_decision"); strings.Join(c, ",") != "pin:changed" { // the refused call; the metadata was pinned by learn's own discover
		t.Errorf("call_decision controls %v", c)
	}
	if after, _ := os.ReadFile(store); string(after) != string(approved) {
		t.Fatalf("warn or enforce changed the store (AC-7)")
	}
}
