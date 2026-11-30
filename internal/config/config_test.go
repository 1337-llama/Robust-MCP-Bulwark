package config

import (
	"encoding/json"
	"os"
	"reflect"
	"strings"
	"testing"
	"time"
)

// Verifies: FR-020 (AC-28: strict version-1 config, defaults, validation)
func TestParse(t *testing.T) {
	c, err := Parse([]byte(`version: 1
servers:
  fs:
    mode: enforce
    arg_roles:
      read_file: {path: fs_path}
secrets: {requests: audit}
`))
	if err != nil {
		t.Fatal(err)
	}
	if c.Servers["fs"].PinRecheckMaxAge.Duration != 300*time.Second || c.Limits.MaxMessageBytes != 4<<20 || !*c.Policy.BaselineAllow ||
		c.Secrets.Requests != "audit" || c.Secrets.Results != "redact" || len(*c.Analyzers.Enabled) != 4 || c.Policy.EvalTimeout.Duration != 50*time.Millisecond {
		t.Errorf("defaults: %+v", c)
	}
	if c, err := Parse([]byte("version: 1\nanalyzers: {enabled: []}\n")); err != nil || len(*c.Analyzers.Enabled) != 0 {
		t.Errorf("explicit empty analyzer list must stay empty: %v", err)
	}
	for name, bad := range map[string]string{
		"unknown key":   "version: 1\nlimts: {}\n",
		"version":       "version: 2\n",
		"mode":          "version: 1\nservers: {fs: {mode: block}}\n",
		"role":          "version: 1\nservers: {fs: {arg_roles: {t: {a: url}}}}\n",
		"min > max":     "version: 1\nservers: {fs: {pin_recheck_max_age: 10s, pin_recheck_min_age: 20s}}\n",
		"analyzer":      "version: 1\nanalyzers: {enabled: [magic]}\n",
		"secret action": "version: 1\nsecrets: {results: deny}\n",
		"duration":      "version: 1\npolicy: {eval_timeout: soon}\n",
		"negative":      "version: 1\npolicy: {eval_timeout: -1s}\n",
		"empty command": "version: 1\nservers: {fs: {command: []}}\n",
		"empty argv[0]": "version: 1\nservers: {fs: {command: [\"\"]}}\n",
		"command + url": "version: 1\nservers: {fs: {command: [x], url: \"https://mcp.example.com/mcp\"}}\n",
		"restart limit": "version: 1\nlimits: {restart_limit: -1}\n",
	} {
		if _, err := Parse([]byte(bad)); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

// Verifies: FR-041 (spec 009 AC-1, AC-5: serve's fields, and servers in file order)
func TestServeFields(t *testing.T) {
	c, err := Parse([]byte("version: 1\nservers:\n  zeta: {command: [z, --flag]}\n  alpha: {mode: enforce}\n  mid: {url: \"https://mcp.example.com/mcp\"}\n"))
	if err != nil {
		t.Fatal(err)
	}
	if got := c.Order(); !reflect.DeepEqual(got, []string{"zeta", "alpha", "mid"}) {
		t.Errorf("order %v", got)
	}
	if !reflect.DeepEqual(c.Servers["zeta"].Command, []string{"z", "--flag"}) || c.Servers["mid"].URL != "https://mcp.example.com/mcp" || c.Limits.RestartLimit != 3 {
		t.Errorf("fields: %+v %+v", c.Servers, c.Limits)
	}
	if got := Default().Order(); len(got) != 0 {
		t.Errorf("default order %v", got)
	}
}

// The published schema (for editors) must name exactly the keys the loader accepts.
func TestSchemaMatchesLoader(t *testing.T) {
	b, err := os.ReadFile("../../schemas/config.v1.json")
	if err != nil {
		t.Fatal(err)
	}
	var s struct {
		Properties map[string]struct{ Properties map[string]any }
	}
	if err := json.Unmarshal(b, &s); err != nil {
		t.Fatal(err)
	}
	check := func(where string, typ reflect.Type, props map[string]any) {
		n := 0
		for i := 0; i < typ.NumField(); i++ {
			if typ.Field(i).Tag.Get("yaml") == "" || typ.Field(i).Tag.Get("yaml") == "-" {
				continue // not read from the file
			}
			n++
			if _, ok := props[strings.Split(typ.Field(i).Tag.Get("yaml"), ",")[0]]; !ok {
				t.Errorf("%s: %s missing from the schema", where, typ.Field(i).Tag.Get("yaml"))
			}
		}
		if len(props) != n {
			t.Errorf("%s: schema has %d keys, loader %d", where, len(props), n)
		}
	}
	top := map[string]any{}
	for k := range s.Properties {
		top[k] = nil
	}
	check("top level", reflect.TypeOf(Config{}), top)
	var srv struct {
		Properties struct {
			Servers struct {
				AdditionalProperties struct{ Properties map[string]any }
			}
		}
	}
	json.Unmarshal(b, &srv)
	check("servers", reflect.TypeOf(Server{}), srv.Properties.Servers.AdditionalProperties.Properties)
	for key, typ := range map[string]reflect.Type{"policy": reflect.TypeOf(Policy{}), "analyzers": reflect.TypeOf(Analyzers{}), "secrets": reflect.TypeOf(Secrets{}), "mrtr": reflect.TypeOf(MRTR{}), "limits": reflect.TypeOf(Limits{}), "broker": reflect.TypeOf(Broker{})} {
		check(key, typ, s.Properties[key].Properties)
	}
}

// Verifies: FR-042 (spec 010 AC-1: labels and their validation)
func TestLabels(t *testing.T) {
	c, err := Parse([]byte(`version: 1
servers:
  notes:
    labels:
      tools: {read_note: [private_source]}
      prompts: {brief: [untrusted_source]}
      resources: {"notes://private/**": [private_source, egress_sink]}
`))
	if err != nil {
		t.Fatal(err)
	}
	if l := c.Servers["notes"].Labels; l.Tools["read_note"][0] != "private_source" || len(l.Resources["notes://private/**"]) != 2 || l.Prompts["brief"][0] != "untrusted_source" {
		t.Errorf("labels %+v", l)
	}
	for name, bad := range map[string]string{
		"unknown label":  "version: 1\nservers: {s: {labels: {tools: {t: [secret]}}}}\n",
		"unknown key":    "version: 1\nservers: {s: {labels: {templates: {t: [egress_sink]}}}}\n",
		"bad pattern":    "version: 1\nservers: {s: {labels: {resources: {\"notes://[a-\": [private_source]}}}}\n",
		"inner **":       "version: 1\nservers: {s: {labels: {resources: {\"notes://**/x\": [private_source]}}}}\n",
		"prompt label":   "version: 1\nservers: {s: {labels: {prompts: {p: [trusted]}}}}\n",
		"resource label": "version: 1\nservers: {s: {labels: {resources: {\"notes://*\": [nope]}}}}\n",
	} {
		if _, err := Parse([]byte(bad)); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

// Verifies: FR-043 (spec 011 AC-1: broker.enabled and broker.approval_ttl, defaults and bounds)
func TestBroker(t *testing.T) {
	c, err := Parse([]byte("version: 1\n"))
	if err != nil {
		t.Fatal(err)
	}
	if !*c.Broker.Enabled || c.Broker.ApprovalTTL.Duration != 120*time.Second {
		t.Errorf("defaults %+v", c.Broker)
	}
	c, err = Parse([]byte("version: 1\nbroker: {enabled: false, approval_ttl: 10m}\n"))
	if err != nil || *c.Broker.Enabled || c.Broker.ApprovalTTL.Duration != 10*time.Minute {
		t.Errorf("explicit %+v %v", c.Broker, err)
	}
	for _, ok := range []string{"10s", "600s"} {
		if _, err := Parse([]byte("version: 1\nbroker: {approval_ttl: " + ok + "}\n")); err != nil {
			t.Errorf("%s rejected: %v", ok, err)
		}
	}
	for _, bad := range []string{"broker: {approval_ttl: 9s}", "broker: {approval_ttl: 0s}", "broker: {approval_ttl: 601s}", "broker: {approval_ttl: -1s}", "broker: {approval_ttl: soon}", "broker: {enabled: maybe}", "broker: {typo: 1}"} {
		if _, err := Parse([]byte("version: 1\n" + bad + "\n")); err == nil {
			t.Errorf("%s: accepted", bad)
		}
	}
}

// Verifies: FR-040 (spec 012 AC-1: url rules, token options only with url, the http_* timeouts and their defaults)
func TestHTTPServer(t *testing.T) {
	c, err := Parse([]byte(`version: 1
servers:
  docs: {url: "https://mcp.example.com/mcp?x=1", token_env: DOCS_MCP_TOKEN, http_request_timeout: 5m}
  lab: {url: "http://127.0.0.1:8080/mcp", token_file: /run/lab.token}
  six: {url: "http://[::1]:9/mcp", http_idle_timeout: 1s}
  low: {url: "http://127.5.6.7/mcp"}
`))
	if err != nil {
		t.Fatal(err)
	}
	d := c.Servers["docs"]
	if d.TokenEnv != "DOCS_MCP_TOKEN" || d.HTTPConnectTimeout.Duration != 10*time.Second || d.HTTPResponseHeaderTimeout.Duration != 30*time.Second ||
		d.HTTPIdleTimeout.Duration != 60*time.Second || d.HTTPRequestTimeout.Duration != 5*time.Minute {
		t.Errorf("docs: %+v", d)
	}
	if s := c.Servers["six"]; s.HTTPIdleTimeout.Duration != time.Second || c.Servers["lab"].TokenFile != "/run/lab.token" {
		t.Errorf("six, lab: %+v %+v", s, c.Servers["lab"])
	}
	for name, url := range map[string]string{
		"localhost":          "http://localhost:8080/mcp",
		"public http":        "http://192.0.2.1/mcp",
		"mapped loopback":    "http://[::ffff:127.0.0.1]/mcp",
		"zone":               "http://[::1%25lo]/mcp",
		"other scheme":       "ftp://mcp.example.com/mcp",
		"user info":          "https://user:pw@mcp.example.com/mcp",
		"fragment":           "https://mcp.example.com/mcp#top",
		"no host":            "https:///mcp",
		"opaque":             "https:mcp.example.com",
		"relative":           "mcp.example.com/mcp",
		"public, upper case": "HTTP://192.0.2.1/mcp",
	} {
		if _, err := Parse([]byte("version: 1\nservers: {s: {url: \"" + url + "\"}}\n")); err == nil {
			t.Errorf("%s (%s): accepted", name, url)
		}
	}
	for name, bad := range map[string]string{
		"both tokens":       "version: 1\nservers: {s: {url: \"https://mcp.example.com/mcp\", token_env: A, token_file: /b}}\n",
		"token_env, no url": "version: 1\nservers: {s: {command: [x], token_env: A}}\n",
		"token_file alone":  "version: 1\nservers: {s: {token_file: /b}}\n",
		"timeout, no url":   "version: 1\nservers: {s: {command: [x], http_idle_timeout: 5s}}\n",
		"negative timeout":  "version: 1\nservers: {s: {url: \"https://mcp.example.com/mcp\", http_connect_timeout: -1s}}\n",
	} {
		if _, err := Parse([]byte(bad)); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}
