package pipeline

import (
	"context"
	"strings"
	"testing"

	"github.com/1337-llama/robust-mcp-bulwark/internal/jsonrpc"
)

const key = "AKIAEXAMPLECANARYLDZ"

func sec(t *testing.T, x *Secrets, mode, method, line string, d Direction) Result {
	t.Helper()
	m := msg(t, line)
	s := &Session{Mode: mode, Method: method}
	if !x.Match(m, d, s) {
		t.Fatalf("no match: %s", line)
	}
	return Chain{x}.Run(context.Background(), m, d, s)
}

func locs(r Result) string {
	var l []string
	for _, f := range r.Findings {
		l = append(l, f.Rule+"@"+f.Location)
	}
	return strings.Join(l, " ")
}

// Verifies: FR-025 (spec 007 AC-3 to AC-8: where, actions per mode, escapes, keys, excerpts)
func TestSecretsRequests(t *testing.T) {
	call := `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"t","arguments":{"opts":{"note":"key AKIAEXAMPLECANARYLDZ"},"` + key + `":1,"AKIAIOSFODNN7EXAMPLE":2}}}`
	deny := &Secrets{Requests: "deny", Results: "redact"}
	r := sec(t, deny, "enforce", "tools/call", call, ClientToServer)
	if r.Verdict != Block || strings.Join(r.Controls, ",") != "secrets:aws-access-key" || !strings.Contains(string(jsonrpc.Serialize(r.Msg.Root)), `Blocked by MCP Bulwark (secrets:aws-access-key)`) {
		t.Fatalf("deny: %+v", r)
	}
	if locs(r) != "aws-access-key@/params/arguments/opts/note aws-access-key@/params/arguments/AKIAEXAMPLECANARYLDZ aws-access-key@/params/arguments/AKIAIOSFODNN7EXAMPLE" {
		t.Errorf("locations (the \\u escape can't hide it; keys count): %s", locs(r))
	}
	for _, f := range r.Findings {
		if strings.Contains(f.Excerpt, "AKIA") {
			t.Errorf("an excerpt holds the secret: %q", f.Excerpt) // AC-8
		}
	}
	red := sec(t, &Secrets{Requests: "redact"}, "enforce", "tools/call", call, ClientToServer)
	out := string(jsonrpc.Serialize(red.Msg.Root))
	if red.Verdict != Modify || strings.Contains(out, "AKIA") || !strings.Contains(out, `"[REDACTED:aws-access-key:1]":1,"[REDACTED:aws-access-key:2]":2`) {
		t.Fatalf("redact: %s", out)
	}
	if a := sec(t, &Secrets{Requests: "audit"}, "enforce", "tools/call", call, ClientToServer); a.Verdict != Forward || len(a.Controls) != 0 || len(a.Findings) != 3 {
		t.Fatalf("audit: %+v", a)
	}
	if w := sec(t, deny, "warn", "tools/call", call, ClientToServer); w.Verdict != Forward || w.Msg.Root != msg(t, call).Root && strings.Contains(string(jsonrpc.Serialize(w.Msg.Root)), "REDACTED") || len(w.Controls) != 1 {
		t.Fatalf("warn forwards unchanged, with the control: %+v", w)
	}
	retry := `{"jsonrpc":"2.0","id":2,"method":"prompts/get","params":{"name":"p","inputResponses":{"k":{"content":{"v":"` + key + `"}}}}}`
	if r := sec(t, deny, "enforce", "prompts/get", retry, ClientToServer); r.Verdict != Block || !strings.Contains(string(jsonrpc.Serialize(r.Msg.Root)), `"code":-32011`) {
		t.Fatalf("an MRTR answer on prompts/get: %+v", r)
	}
}

func TestSecretsResults(t *testing.T) {
	x := &Secrets{Requests: "deny", Results: "redact"}
	res := `{"jsonrpc":"2.0","id":1,"result":{"content":[{"type":"text","text":"k=` + key + `;"},{"type":"image","data":"` + key + `","mimeType":"image/png"}],"structuredContent":{"a":["` + key + `"]}}}`
	r := sec(t, x, "warn", "tools/call", res, ServerToClient)
	out := string(jsonrpc.Serialize(r.Msg.Root))
	if r.Verdict != Modify || strings.Count(out, "AKIA") != 1 || !strings.Contains(out, `"text":"k=[REDACTED:aws-access-key];"`) || !strings.Contains(out, `"data":"`+key+`"`) {
		t.Fatalf("results are redacted in warn too; base64 data is not scanned: %s", out)
	}
	errr := `{"jsonrpc":"2.0","id":1,"error":{"code":-1,"message":"bad key ` + key + `","data":{"k":"` + key + `"}}}`
	if r := sec(t, x, "enforce", "tools/call", errr, ServerToClient); strings.Contains(string(jsonrpc.Serialize(r.Msg.Root)), "AKIA") {
		t.Fatal("error message and data are redacted")
	}
	rr := `{"jsonrpc":"2.0","id":1,"result":{"contents":[{"uri":"file:///x","text":"` + key + `"}]}}`
	if r := sec(t, x, "enforce", "resources/read", rr, ServerToClient); strings.Contains(string(jsonrpc.Serialize(r.Msg.Root)), "AKIA") {
		t.Fatal("resource text is redacted")
	}
	if a := sec(t, &Secrets{Results: "audit"}, "enforce", "tools/call", res, ServerToClient); a.Verdict != Forward || len(a.Controls) != 0 {
		t.Fatalf("results: audit: %+v", a)
	}
}
