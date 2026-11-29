package policy

import (
	"context"
	"fmt"

	"github.com/open-policy-agent/opa/v1/ast"
	"github.com/open-policy-agent/opa/v1/storage/inmem"
	"github.com/open-policy-agent/opa/v1/tester"
)

// TestResult is one Rego test case.
type TestResult struct {
	Name string
	Pass bool
	Err  string
}

// Test runs every *_test.rego in dirs through OPA's test runner, compiled with
// the gateway's capabilities, input schema and baseline (spec 006 AC-17). An
// error means a policy failed to load.
func Test(ctx context.Context, dirs []string, baselineAllow bool) ([]TestResult, error) {
	mods, err := Modules(dirs, baselineAllow, true)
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
	comp := ast.NewCompiler().WithCapabilities(caps).WithSchemas(ss)
	store := inmem.New()
	txn, err := store.NewTransaction(ctx)
	if err != nil {
		return nil, err
	}
	defer store.Abort(ctx, txn)
	ch, err := tester.NewRunner().SetCompiler(comp).SetStore(store).SetModules(parsed).RaiseBuiltinErrors(true).SetDefaultRegoVersion(ast.RegoV1).RunTests(ctx, txn)
	if err != nil {
		return nil, err
	}
	var out []TestResult
	for r := range ch {
		t := TestResult{Name: r.Package + "." + r.Name, Pass: !r.Fail && r.Error == nil}
		if r.Error != nil {
			t.Err = r.Error.Error()
		} else if r.Fail && r.FailedAt != nil {
			t.Err = fmt.Sprintf("failed at %v", r.FailedAt)
		}
		out = append(out, t)
	}
	return out, nil
}
