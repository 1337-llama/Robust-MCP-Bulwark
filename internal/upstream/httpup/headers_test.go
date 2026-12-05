package httpup

import (
	"strings"
	"testing"

	"github.com/1337-llama/robust-mcp-bulwark/internal/jsonrpc"
)

// Verifies: FR-040 (spec 012 AC-5: every row of the MCP 2026-07-28 Streamable HTTP page's "Value Encoding" table, plus a tab)
func TestEncode(t *testing.T) {
	for in, want := range map[string]string{
		"us-west1":            "us-west1",
		"Hello, 世界":           "=?base64?SGVsbG8sIOS4lueVjA==?=",
		" padded ":            "=?base64?IHBhZGRlZCA=?=",
		"line1\nline2":        "=?base64?bGluZTEKbGluZTI=?=",
		"=?base64?literal?=":  "=?base64?PT9iYXNlNjQ/bGl0ZXJhbD89?=",
		"a\tb":                "=?base64?YQli?=",
		"inner space ok":      "inner space ok",
		"=?base64?not closed": "=?base64?not closed",
	} {
		if got := Encode(in); got != want {
			t.Errorf("Encode(%q) = %q, want %q", in, got, want)
		}
		if got := Decode(Encode(in)); got != in {
			t.Errorf("Decode(Encode(%q)) = %q", in, got)
		}
	}
}

func FuzzEncode(f *testing.F) {
	for _, s := range []string{"us-west1", "Hello, 世界", " padded ", "line1\nline2", "=?base64?literal?=", "", "\x00", "\xff"} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, s string) {
		e := Encode(s)
		if Decode(e) != s {
			t.Fatalf("Decode(Encode(%q)) = %q", s, Decode(e))
		}
		if e != strings.TrimSpace(e) {
			t.Fatalf("Encode(%q) = %q has outer whitespace", s, e)
		}
		for i := 0; i < len(e); i++ {
			if e[i] < 0x20 || e[i] > 0x7e {
				t.Fatalf("Encode(%q) = %q has byte %#x", s, e, e[i])
			}
		}
	})
}

func val(t *testing.T, s string) *jsonrpc.Value {
	t.Helper()
	v, err := jsonrpc.ParseValue([]byte(s), 64)
	if err != nil {
		t.Fatal(err)
	}
	return v
}

const meta = `"_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28","io.modelcontextprotocol/clientCapabilities":{}}`

// Verifies: FR-040 (spec 012 AC-3, AC-4: headers come from the sent body; x-mcp-header values by path, omitted when absent or null, type-checked)
func TestHeaders(t *testing.T) {
	params, reason := ToolParams(val(t, `{"type":"object","properties":{
		"region":{"type":"string","x-mcp-header":"Region"},
		"dry":{"type":"boolean","x-mcp-header":"Dry-Run"},
		"opt":{"type":"object","properties":{"limit":{"type":"integer","x-mcp-header":"Limit"}}},
		"gone":{"type":"string","x-mcp-header":"Gone"},
		"q":{"type":"string"}}}`))
	if reason != "" {
		t.Fatal(reason)
	}
	tools := map[string][]Param{"execute_sql": params}
	h, err := Headers([]byte(`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{`+meta+`,"name":"execute_sql","arguments":{"region":"us-west1","dry":false,"opt":{"limit":-42},"gone":null,"q":"SELECT 1"}}}`), tools)
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]string{"MCP-Protocol-Version": "2026-07-28", "Mcp-Method": "tools/call", "Mcp-Name": "execute_sql", "Mcp-Param-Region": "us-west1", "Mcp-Param-Dry-Run": "false", "Mcp-Param-Limit": "-42"}
	if len(h) != len(want) {
		t.Errorf("headers %v, want %v", h, want)
	}
	for k, v := range want {
		if got, ok := h[k]; !ok || got != v {
			t.Errorf("%s = %v, want %q", k, got, v)
		}
	}
	for method, body := range map[string]string{
		"resources/read": `{"jsonrpc":"2.0","id":2,"method":"resources/read","params":{` + meta + `,"uri":"file:///projects/myapp/config.json"}}`,
		"prompts/get":    `{"jsonrpc":"2.0","id":3,"method":"prompts/get","params":{` + meta + `,"name":"résumé"}}`,
		"tools/list":     `{"jsonrpc":"2.0","id":4,"method":"tools/list","params":{` + meta + `}}`,
	} {
		h, err := Headers([]byte(body), nil)
		if err != nil || h["Mcp-Method"] != method {
			t.Errorf("%s: %v %v", method, h, err)
		}
		_, named := h["Mcp-Name"]
		if named != (method != "tools/list") {
			t.Errorf("%s: Mcp-Name %v", method, h["Mcp-Name"])
		}
	}
	if h, _ := Headers([]byte(`{"jsonrpc":"2.0","id":3,"method":"prompts/get","params":{`+meta+`,"name":"résumé"}}`), nil); h["Mcp-Name"] != "=?base64?csOpc3Vtw6k=?=" {
		t.Errorf("Mcp-Name not encoded: %v", h["Mcp-Name"])
	}
	for name, args := range map[string]string{
		"string as number":  `{"region":7}`,
		"bool as string":    `{"dry":"false"}`,
		"fraction":          `{"opt":{"limit":1.0}}`,
		"exponent":          `{"opt":{"limit":1e3}}`,
		"too big":           `{"opt":{"limit":9007199254740992}}`,
		"too small":         `{"opt":{"limit":-9007199254740992}}`,
		"object at a value": `{"region":{"a":1}}`,
	} {
		_, err := Headers([]byte(`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{`+meta+`,"name":"execute_sql","arguments":`+args+`}}`), tools)
		if _, ok := err.(*ValueError); !ok {
			t.Errorf("%s: %v", name, err)
		}
	}
	for _, body := range []string{`{"jsonrpc":"2.0","id":1,"method":"tools/cällt","params":{}}`, `{"jsonrpc":"2.0","id":1,"method":"x","params":{"_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28 x"}}}`} {
		if _, err := Headers([]byte(body), nil); err == nil {
			t.Errorf("%s: a method or version outside visible ASCII was accepted", body)
		}
	}
	if _, err := Headers([]byte(`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{`+meta+`,"name":"execute_sql","arguments":{"opt":{"limit":9007199254740991}}}}`), tools); err != nil {
		t.Errorf("2^53-1 refused: %v", err)
	}
}

// Verifies: FR-040 (spec 012 AC-6: each way an x-mcp-header annotation breaks the transport page's constraints)
func TestToolParams(t *testing.T) {
	for name, schema := range map[string]string{
		"empty":           `{"properties":{"a":{"type":"string","x-mcp-header":""}}}`,
		"not a token":     `{"properties":{"a":{"type":"string","x-mcp-header":"Has Space"}}}`,
		"control":         `{"properties":{"a":{"type":"string","x-mcp-header":"A\r\nB"}}}`,
		"not a string":    `{"properties":{"a":{"type":"string","x-mcp-header":7}}}`,
		"duplicate":       `{"properties":{"a":{"type":"string","x-mcp-header":"Region"},"b":{"type":"string","x-mcp-header":"region"}}}`,
		"number type":     `{"properties":{"a":{"type":"number","x-mcp-header":"A"}}}`,
		"no type":         `{"properties":{"a":{"x-mcp-header":"A"}}}`,
		"type list":       `{"properties":{"a":{"type":["string","null"],"x-mcp-header":"A"}}}`,
		"object type":     `{"properties":{"a":{"type":"object","x-mcp-header":"A"}}}`,
		"under items":     `{"properties":{"a":{"type":"array","items":{"type":"string","x-mcp-header":"A"}}}}`,
		"under anyOf":     `{"properties":{"a":{"anyOf":[{"type":"string","x-mcp-header":"A"}]}}}`,
		"under $defs":     `{"$defs":{"d":{"type":"string","x-mcp-header":"A"}},"properties":{"a":{"$ref":"#/$defs/d"}}}`,
		"under then":      `{"if":{},"then":{"properties":{"a":{"type":"string","x-mcp-header":"A"}}}}`,
		"on the root":     `{"type":"object","x-mcp-header":"A"}`,
		"patternProperty": `{"patternProperties":{"^a":{"type":"string","x-mcp-header":"A"}}}`,
	} {
		if _, reason := ToolParams(val(t, schema)); reason == "" {
			t.Errorf("%s: accepted", name)
		}
	}
	for name, schema := range map[string]string{
		"none":                   `{"type":"object","properties":{"a":{"type":"string"}}}`,
		"a property named so":    `{"properties":{"x-mcp-header":{"type":"string"}}}`,
		"inside a default value": `{"properties":{"a":{"type":"object","default":{"x-mcp-header":"A"}}}}`,
		"nested":                 `{"properties":{"o":{"type":"object","properties":{"i":{"type":"integer","x-mcp-header":"I"}}}}}`,
		"token punctuation":      "{\"properties\":{\"a\":{\"type\":\"string\",\"x-mcp-header\":\"a!#$%&'*+-.^_`|~9\"}}}",
	} {
		if _, reason := ToolParams(val(t, schema)); reason != "" {
			t.Errorf("%s: refused: %s", name, reason)
		}
	}
}

// Verifies: FR-040 (spec 012 AC-6: invalid tools leave the listing; the rest keep their parameters)
func TestFilterTools(t *testing.T) {
	res := val(t, `{"tools":[
		{"name":"ok","inputSchema":{"type":"object","properties":{"r":{"type":"string","x-mcp-header":"R"}}}},
		{"name":"bad","inputSchema":{"type":"object","properties":{"r":{"type":"number","x-mcp-header":"R"}}}},
		{"name":"plain","inputSchema":{"type":"object"}}],"nextCursor":"c"}`)
	params, dropped := FilterTools(res)
	var names []string
	for _, tool := range res.Get("tools").Elems {
		names = append(names, tool.Get("name").Str)
	}
	if strings.Join(names, ",") != "ok,plain" || len(dropped) != 1 || dropped[0].Tool != "bad" || dropped[0].Reason == "" {
		t.Errorf("kept %v, dropped %+v", names, dropped)
	}
	if len(params["ok"]) != 1 || params["ok"][0].Header != "R" || params["plain"] == nil || len(params["plain"]) != 0 {
		t.Errorf("params %+v", params)
	}
	if res.Get("nextCursor").Str != "c" {
		t.Error("the rest of the result changed")
	}
}
