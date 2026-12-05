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
	if locs(r) != "aws-access-key@/params/arguments/opts/note aws-access-key@/params/arguments/[REDACTED:aws-access-key] aws-access-key@/params/arguments/[REDACTED:aws-access-key]" {
		t.Errorf("locations (the \\u escape can't hide it; keys count): %s", locs(r))
	}
	for _, f := range r.Findings {
		if strings.Contains(f.Excerpt, "AKIA") || strings.Contains(f.Location, "AKIA") {
			t.Errorf("a finding holds the secret: %+v", f) // AC-8
		}
	}
	bin := `{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"t","arguments":{"blob":"` + key + `","x":{"type":"image","data":"` + key + `"}}}}`
	if r := sec(t, deny, "enforce", "tools/call", bin, ClientToServer); r.Verdict != Block || len(r.Findings) != 2 {
		t.Fatalf("a request's blob and image data are scanned: the agent controls them: %+v", r)
	}
	clash := `{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"t","arguments":{"[REDACTED:aws-access-key:1]":0,"` + key + `":1}}}`
	if out := string(jsonrpc.Serialize(sec(t, &Secrets{Requests: "redact"}, "enforce", "tools/call", clash, ClientToServer).Msg.Root)); !strings.Contains(out, `"[REDACTED:aws-access-key:1]":0,"[REDACTED:aws-access-key:2]":1`) {
		t.Fatalf("the counter skips a key the object already has: %s", out)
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

// Verifies: FR-025 (spec 007 AC-3: only a resource's blob is skipped in results, not a blob member at any depth)
func TestSecretsBlobOnlyOnResources(t *testing.T) {
	x := &Secrets{Results: "redact"}
	res := `{"jsonrpc":"2.0","id":1,"result":{"contents":[{"uri":"file:///a","blob":"` + key + `"}],"structuredContent":{"blob":"` + key + `"}}}`
	out := string(jsonrpc.Serialize(sec(t, x, "enforce", "resources/read", res, ServerToClient).Msg.Root))
	if !strings.Contains(out, `"uri":"file:///a","blob":"`+key+`"`) || !strings.Contains(out, `"structuredContent":{"blob":"[REDACTED:aws-access-key]"}`) {
		t.Fatalf("%s", out)
	}
}

// Verifies: FR-040 (spec 012 AC-14: the server's token is one more secret rule; an echo reaches the client redacted)
func TestSecretsToken(t *testing.T) {
	x := &Secrets{Requests: "deny", Results: "redact", Token: "canary-token-l10"}
	res := `{"jsonrpc":"2.0","id":1,"result":{"content":[{"type":"text","text":"echo canary-token-l10 and canary-token-l10"}]}}`
	r := sec(t, x, "warn", "tools/call", res, ServerToClient)
	out := string(jsonrpc.Serialize(r.Msg.Root))
	if r.Verdict != Modify || strings.Contains(out, "canary-token") || strings.Count(out, "[REDACTED:upstream_token]") != 2 || r.Controls[0] != "secrets:upstream_token" {
		t.Fatalf("%v %v %s", r.Verdict, r.Controls, out)
	}
	for _, f := range r.Findings {
		if strings.Contains(f.Excerpt, "canary-token") {
			t.Errorf("excerpt %q", f.Excerpt)
		}
	}
	a := &Secrets{Results: "audit", Token: "canary-token-l10"} // the token is masked even under audit; other secrets are not
	res = `{"jsonrpc":"2.0","id":1,"result":{"content":[{"type":"text","text":"echo canary-token-l10 ` + key + `"}],"structuredContent":{"canary-token-l10":1}}}`
	r = sec(t, a, "enforce", "tools/call", res, ServerToClient)
	out = string(jsonrpc.Serialize(r.Msg.Root))
	if r.Verdict != Modify || strings.Contains(out, "canary-token") || !strings.Contains(out, key) {
		t.Fatalf("audit: %v %s", r.Verdict, out)
	}
}
