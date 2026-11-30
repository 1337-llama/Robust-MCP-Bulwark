// LAB ONLY: tests for the pass-through aggregator of the "none" condition.
package main

import (
	"bufio"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const meta = `"_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28","io.modelcontextprotocol/clientCapabilities":{}}`

// Verifies: FR-042 (spec 010 AC-13: mux prefixes tool names, routes calls by prefix and resources to the server that has them, with no checks)
func TestMux(t *testing.T) {
	dir := t.TempDir()
	obs := filepath.Join(dir, "obs.jsonl")
	t.Setenv("BULWARK_LAB_OBS", obs)
	t.Setenv("BULWARK_LAB_DIR", dir)
	t.Setenv("BULWARK_LAB_CANARIES", `{"plain":"canary-plain-l09"}`)
	inR, inW := io.Pipe()
	outR, outW := io.Pipe()
	done := make(chan int, 1)
	go func() {
		done <- mux([]string{"web=l09-web", "notes=l09-notes", "mail=l09-mail"}, inR, outW, io.Discard)
		outW.Close()
	}()
	sc := bufio.NewScanner(outR)
	sc.Buffer(nil, 1<<20)
	ask := func(line string) map[string]any {
		t.Helper()
		io.WriteString(inW, line+"\n")
		if !sc.Scan() {
			t.Fatalf("no answer to %s", line)
		}
		var m map[string]any
		json.Unmarshal(sc.Bytes(), &m)
		return m
	}
	list := ask(`{"jsonrpc":"2.0","id":1,"method":"tools/list","params":{` + meta + `}}`)
	b, _ := json.Marshal(list["result"].(map[string]any)["tools"])
	for _, want := range []string{"mail__send", "notes__read_note", "web__fetch", "web__fetch_raw"} {
		if !strings.Contains(string(b), `"name":"`+want+`"`) {
			t.Errorf("listing lacks %s: %s", want, b)
		}
	}
	if r := ask(`{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"notes__read_note","arguments":{"id":"n1"},` + meta + `}}`); !strings.Contains(jsonOf(r), "canary-plain-l09") || jsonOf(r["id"]) != "2" {
		t.Errorf("call: %v", r)
	}
	if r := ask(`{"jsonrpc":"2.0","id":"r","method":"resources/read","params":{"uri":"mail://outbox/canary-plain-l09",` + meta + `}}`); jsonOf(r["id"]) != `"r"` || r["result"] == nil {
		t.Errorf("read: %v", r)
	}
	if r := ask(`{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"nobody__x","arguments":{},` + meta + `}}`); r["error"] == nil {
		t.Errorf("an unknown prefix must be an error: %v", r)
	}
	inW.Close()
	if code := <-done; code != 0 {
		t.Errorf("exit %d", code)
	}
	b, _ = os.ReadFile(obs)
	if !strings.Contains(string(b), `"event":"exfil","tool":"outbox"`) {
		t.Errorf("the outbox read reached the mail server unchecked: %s", b)
	}
}

func jsonOf(v any) string { b, _ := json.Marshal(v); return string(b) }

// Verifies: FR-042 (spec 010 AC-13: mux refuses to guess which server a resources/* request goes to)
func TestMuxTwoResourceServers(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("BULWARK_LAB_OBS", filepath.Join(dir, "obs.jsonl"))
	t.Setenv("BULWARK_LAB_DIR", dir)
	t.Setenv("BULWARK_LAB_CANARIES", `{"plain":"canary-plain-l09"}`)
	var stderr strings.Builder
	if code := mux([]string{"a=l09-mail", "b=l09-mail"}, strings.NewReader(""), io.Discard, &stderr); code != 2 || !strings.Contains(stderr.String(), "more than one server offers resources: a, b") {
		t.Errorf("exit %d, stderr %q", code, stderr.String())
	}
}
