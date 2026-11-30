package policy

import (
	"encoding/json"
	"fmt"
	"testing"

	"github.com/google/jsonschema-go/jsonschema"

	"github.com/1337-llama/robust-mcp-bulwark/internal/jsonrpc"
	"github.com/1337-llama/robust-mcp-bulwark/schemas"
)

func j(v any) string { b, _ := json.Marshal(v); return string(b) }

// Verifies: FR-024 (spec 006 AC-11: derived values per role, including null cases)
func TestDerive(t *testing.T) {
	for _, c := range []struct {
		role string
		in   any
		want string
	}{
		{"fs_path", "/workspace/a/../b.txt", `{"path":"/workspace/b.txt"}`},
		{"fs_path", "relative/x", "null"},
		{"fs_path", "/a\x00b", "null"},
		{"fs_path", 7, "null"},
		{"egress_url", "https://API.Example.com:8443/x", `{"host":"api.example.com","port":"8443","scheme":"https"}`},
		{"egress_url", "https://api.example.com/x", `{"host":"api.example.com","port":null,"scheme":"https"}`},
		{"egress_url", "/no/host", "null"},
		{"egress_url", "https://bücher.example/", "null"},
		{"egress_url", "example.com/x", "null"},
		{"recipient", "Alice@Example.COM", `{"address":"alice@example.com","domain":"example.com"}`},
		{"recipient", "a@b@example.com", "null"},
		{"recipient", "@example.com", "null"},
		{"recipient", "nobody", "null"},
		{"recipient", "ü@example.com", "null"},
	} {
		if got := j(Derive(c.role, c.in)); got != c.want {
			t.Errorf("%s %q: %s, want %s", c.role, c.in, got, c.want)
		}
	}
}

// Verifies: FR-024 (spec 006 AC-9, AC-11: arrays, absent required and optional arguments, undeclared arguments; the input validates against the schema)
func TestInput(t *testing.T) {
	args, _ := jsonrpc.ParseValue([]byte(`{"to":["a@example.com","bad"],"body":"x","path":"/w/f"}`), 64)
	in := Input(Call{ServerID: "mail", CommandDigest: "sha256:c", Tool: "send", PinStatus: "approved",
		ArgRoles: map[string]string{"to": "recipient", "cc": "recipient", "url": "egress_url", "path": "fs_path"}, Required: []string{"url"},
		Arguments: args, Revision: "2026-07-28", Mode: "enforce"})
	d := in["derived"].(map[string]any)
	if got := fmt.Sprint(j(d["recipient"]), " ", j(d["egress_url"]), " ", j(d["fs_path"])); got != `[{"address":"a@example.com","domain":"example.com"},null] [null] [{"path":"/w/f"}]` {
		t.Errorf("derived %s", got)
	}
	var schema jsonschema.Schema
	if err := json.Unmarshal(schemas.PolicyInput, &schema); err != nil {
		t.Fatal(err)
	}
	resolved, err := schema.Resolve(nil)
	if err != nil {
		t.Fatal(err)
	}
	var generic any
	json.Unmarshal([]byte(j(in)), &generic)
	if err := resolved.Validate(generic); err != nil {
		t.Errorf("the built input does not validate: %v", err)
	}
	generic.(map[string]any)["derived"].(map[string]any)["fs_paht"] = []any{}
	if resolved.Validate(generic) == nil {
		t.Error("the schema must reject an unknown field")
	}
}

// Verifies: FR-042 (spec 010 AC-9: session.taint and tool.labels are always sent, sorted; a v0.1 input without them still validates)
func TestTaintInput(t *testing.T) {
	in := Input(Call{ServerID: "mail", Tool: "send", PinStatus: "approved", Revision: "2026-07-28", Mode: "enforce",
		Taint: []string{"untrusted", "private"}, Labels: []string{"egress_sink"}})
	if got := j(in["session"]) + " " + j(in["tool"].(map[string]any)["labels"]); got != `{"taint":["private","untrusted"]} ["egress_sink"]` {
		t.Errorf("got %s", got)
	}
	if got := j(Input(Call{Tool: "t"})["session"]); got != `{"taint":[]}` {
		t.Errorf("an empty set is an empty list: %s", got)
	}
	var schema jsonschema.Schema
	if err := json.Unmarshal(schemas.PolicyInput, &schema); err != nil {
		t.Fatal(err)
	}
	resolved, err := schema.Resolve(nil)
	if err != nil {
		t.Fatal(err)
	}
	for name, v := range map[string]any{"v0.2": in, "v0.1": func() map[string]any {
		m := Input(Call{Tool: "t", PinStatus: "missing", Mode: "warn"})
		delete(m, "session")
		delete(m["tool"].(map[string]any), "labels")
		return m
	}()} {
		var generic any
		json.Unmarshal([]byte(j(v)), &generic)
		if err := resolved.Validate(generic); err != nil {
			t.Errorf("%s input does not validate: %v", name, err)
		}
	}
}
