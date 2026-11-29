// Package policy evaluates operator Rego policies on tool calls (spec 006,
// DESIGN.md §5.6). OPA does the sandboxing, type checking and testing; this
// package adds the loader rules, the deadline and the combiner.
package policy

import (
	"context"
	_ "embed"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/open-policy-agent/opa/v1/ast"
	"github.com/open-policy-agent/opa/v1/rego"

	"github.com/1337-llama/robust-mcp-bulwark/schemas"
)

//go:embed baseline.rego
var baseline string

// Decision is the combiner's result (AC-6).
type Decision struct {
	Outcome          string   // allow | deny | approval_required
	Controls         []string // sorted policy:<id>, or policy:default-deny
	Reason           string   // "" | eval_error | timeout
	Deny, Ask, Allow []string
}

// Engine holds the prepared query (AC-5).
type Engine struct {
	query   rego.PreparedEvalQuery
	timeout time.Duration
}

// Capabilities are OPA's for the pinned version minus every built-in marked
// nondeterministic: no network, no clock, no randomness (AC-2, T-19).
func Capabilities() (*ast.Capabilities, []string) {
	c := ast.CapabilitiesForThisVersion()
	var kept []*ast.Builtin
	var removed []string
	for _, b := range c.Builtins {
		if b.Nondeterministic {
			removed = append(removed, b.Name)
			continue
		}
		kept = append(kept, b)
	}
	c.Builtins = kept
	sort.Strings(removed)
	return c, removed
}

// Modules reads every *.rego in dirs except *_test.rego (AC-1), plus the
// baseline when it is on (AC-7). Test files are included when tests is true.
func Modules(dirs []string, baselineAllow, tests bool) (map[string]string, error) {
	mods := map[string]string{}
	if baselineAllow {
		mods["bulwark/baseline.rego"] = baseline
	}
	for _, d := range dirs {
		entries, err := os.ReadDir(d) // not Glob: a missing directory, or one named with *, must not load silently (AC-4)
		if err != nil {
			return nil, fmt.Errorf("policy directory %s: %w", d, err)
		}
		policies := 0
		for _, e := range entries {
			f := filepath.Join(d, e.Name())
			if !e.IsDir() && strings.HasSuffix(f, ".rego") && !strings.HasSuffix(f, "_test.rego") {
				policies++
			}
		}
		if policies == 0 { // a configured directory is expected to hold policies; an empty one is a mistake
			return nil, fmt.Errorf("policy directory %s has no .rego policy files (*_test.rego files are tests, not policies, and policy test needs the policies they test)", d)
		}
		for _, e := range entries {
			f := filepath.Join(d, e.Name())
			if e.IsDir() || !strings.HasSuffix(f, ".rego") || (strings.HasSuffix(f, "_test.rego") && !tests) {
				continue
			}
			b, err := os.ReadFile(f)
			if err != nil {
				return nil, err
			}
			mods[f] = string(b)
		}
	}
	return mods, nil
}

// Parse parses modules with Rego v1 syntax and applies the loader rules:
// package bulwark.authz (AC-1), and deny/ask/allow only as partial sets (AC-3a).
func Parse(mods map[string]string) (map[string]*ast.Module, error) {
	out := map[string]*ast.Module{}
	for name, src := range mods {
		m, err := ast.ParseModuleWithOpts(name, src, ast.ParserOptions{RegoVersion: ast.RegoV1})
		if err != nil {
			return nil, err
		}
		if !strings.HasSuffix(name, "_test.rego") && m.Package.Path.String() != "data.bulwark.authz" {
			return nil, fmt.Errorf("%s: package must be bulwark.authz, not %s", name, strings.TrimPrefix(m.Package.Path.String(), "data."))
		}
		for _, r := range m.Rules {
			n := r.Head.Name.String()
			if len(r.Head.Reference) > 0 {
				n = r.Head.Reference[0].Value.String()
			}
			if (n == "deny" || n == "ask" || n == "allow") && r.Head.RuleKind() != ast.MultiValue {
				return nil, fmt.Errorf("%s:%d: %s must be a partial set (%s contains \"<id>\" if {...})", name, r.Location.Row, n, n)
			}
		}
		out[name] = m
	}
	return out, nil
}

// SchemaSet is the decision-input schema used for type checking (AC-3).
func SchemaSet() (*ast.SchemaSet, error) {
	var schema any
	if err := json.Unmarshal(schemas.PolicyInput, &schema); err != nil {
		return nil, err
	}
	ss := ast.NewSchemaSet()
	ss.Put(ast.SchemaRootRef, schema) // the root entry is the input schema
	return ss, nil
}

// Load compiles and prepares the policies (AC-1 to AC-5). Any error means the
// gateway must not start, in every mode (AC-4).
func Load(dirs []string, baselineAllow bool, timeout time.Duration) (*Engine, error) {
	mods, err := Modules(dirs, baselineAllow, false)
	if err != nil {
		return nil, err
	}
	parsed, err := Parse(mods)
	if err != nil {
		return nil, err
	}
	caps, _ := Capabilities()
	ss, err := SchemaSet()
	if err != nil {
		return nil, err
	}
	opts := []func(*rego.Rego){rego.Query("data.bulwark.authz"), rego.Capabilities(caps), rego.Schemas(ss), rego.StrictBuiltinErrors(true), rego.SetRegoVersion(ast.RegoV1)}
	for _, m := range parsed {
		opts = append(opts, rego.ParsedModule(m))
	}
	q, err := rego.New(opts...).PrepareForEval(context.Background())
	if err != nil {
		return nil, err
	}
	if timeout == 0 {
		timeout = 50 * time.Millisecond
	}
	return &Engine{query: q, timeout: timeout}, nil
}

func deny(reason string) Decision {
	return Decision{Outcome: "deny", Controls: []string{"policy:default-deny"}, Reason: reason}
}

// Decide evaluates one decision input; it never returns an error (AC-5, AC-6).
func (e *Engine) Decide(ctx context.Context, input any) Decision {
	ctx, cancel := context.WithTimeout(ctx, e.timeout)
	defer cancel()
	rs, err := e.query.Eval(ctx, rego.EvalInput(input))
	if err != nil {
		if errors.Is(ctx.Err(), context.DeadlineExceeded) {
			return deny("timeout")
		}
		return deny("eval_error")
	}
	doc := map[string]any{}
	if len(rs) == 1 && len(rs[0].Expressions) == 1 {
		d, ok := rs[0].Expressions[0].Value.(map[string]any)
		if !ok {
			return deny("eval_error")
		}
		doc = d
	}
	var dec Decision
	for _, k := range []struct {
		name string
		dst  *[]string
	}{{"deny", &dec.Deny}, {"ask", &dec.Ask}, {"allow", &dec.Allow}} {
		v, ok := doc[k.name]
		if !ok {
			continue
		}
		items, ok := v.([]any)
		if !ok {
			return deny("eval_error")
		}
		for _, it := range items {
			s, ok := it.(string)
			if !ok {
				return deny("eval_error") // anything but sets of strings (AC-5)
			}
			*k.dst = append(*k.dst, s)
		}
		sort.Strings(*k.dst)
	}
	ids := func(xs []string) []string {
		var out []string
		for _, x := range xs {
			out = append(out, "policy:"+x)
		}
		return out
	}
	switch {
	case len(dec.Deny) > 0:
		dec.Outcome, dec.Controls = "deny", ids(dec.Deny)
	case len(dec.Ask) > 0:
		dec.Outcome, dec.Controls = "approval_required", ids(dec.Ask) // v0.1: denied (FR-023)
	case len(dec.Allow) > 0:
		dec.Outcome = "allow"
	default:
		dec.Outcome, dec.Controls = "deny", []string{"policy:default-deny"}
	}
	return dec
}
