package main

import (
	"bufio"
	"io"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/1337-llama/robust-mcp-bulwark/internal/jsonrpc"
	"github.com/1337-llama/robust-mcp-bulwark/internal/registry"
)

// Verifies: FR-021 (spec 005 AC-15: a CLI approval reaches a running gateway within about 1 s; the client is notified and sees the tool)
func TestApproveLive(t *testing.T) {
	dir := t.TempDir()
	fake := filepath.Join(dir, "fakeupstream")
	if out, err := exec.Command("go", "build", "-o", fake, "../../internal/proxy/fakeupstream").CombinedOutput(); err != nil {
		t.Fatal(string(out))
	}
	t.Setenv("FAKE", "tools=1")
	state := filepath.Join(dir, "state")
	inR, inW := io.Pipe()
	outR, outW := io.Pipe()
	done := make(chan int, 1)
	go func() {
		done <- run([]string{"wrap", "--server-id", "s", "--mode", "enforce", "--state-dir", state, "--config", filepath.Join(dir, "none.yaml"), "--", fake}, inR, outW, io.Discard)
		outW.Close()
	}()
	lines := make(chan string, 16)
	go func() {
		sc := bufio.NewScanner(outR)
		for sc.Scan() {
			lines <- sc.Text()
		}
		close(lines)
	}()
	recv := func(want string) string {
		t.Helper()
		for {
			select {
			case l, ok := <-lines:
				if !ok {
					t.Fatal("gateway closed")
				}
				if strings.Contains(l, want) {
					return l
				}
			case <-time.After(3 * time.Second):
				t.Fatalf("no line containing %q", want)
			}
		}
	}
	send := func(s string) { io.WriteString(inW, s+"\n") }
	send(`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-11-25","capabilities":{},"clientInfo":{"name":"t","version":"1"}}}`)
	recv(`"id":1`)
	send(`{"jsonrpc":"2.0","method":"notifications/initialized"}`)
	send(`{"jsonrpc":"2.0","id":2,"method":"tools/list"}`)
	if l := recv(`"id":2`); strings.Contains(l, `"name":"a"`) || !strings.Contains(l, `"tools":[]`) {
		t.Fatalf("an unapproved tool was listed: %s", l)
	}
	o, err := registry.ObservedStore{Path: filepath.Join(state, "pins", "s.observed.json")}.Load()
	if err != nil || o.Tools["a"] == nil {
		t.Fatalf("observation file: %v %+v", err, o)
	}
	start := time.Now()
	if code := run([]string{"tools", "approve", "--server-id", "s", "--state-dir", state, "--config", filepath.Join(dir, "none.yaml"), "a", "--fingerprint", o.Tools["a"].Fingerprint}, strings.NewReader(""), io.Discard, io.Discard); code != 0 {
		t.Fatalf("approve: %d", code)
	}
	recv(`notifications/tools/list_changed`)
	if d := time.Since(start); d > 2500*time.Millisecond {
		t.Errorf("list_changed after %v", d)
	}
	send(`{"jsonrpc":"2.0","id":3,"method":"tools/list"}`)
	m, _ := jsonrpc.Parse([]byte(recv(`"id":3`)), 64)
	var names []string
	for _, e := range m.Root.Get("result").Get("tools").Elems {
		names = append(names, e.Get("name").Str)
	}
	if strings.Join(names, ",") != "a" {
		t.Fatalf("after approval the client sees %v, want [a]", names)
	}
	inW.Close()
	<-done
}
