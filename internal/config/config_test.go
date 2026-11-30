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
