package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"

	"github.com/1337-llama/robust-mcp-bulwark/internal/policy"
	"github.com/1337-llama/robust-mcp-bulwark/internal/termsafe"
)

type dirList []string

func (d *dirList) String() string     { return fmt.Sprint(*d) }
func (d *dirList) Set(v string) error { *d = append(*d, v); return nil }

// policyTest is `bulwark policy test` (spec 006 AC-17, AC-18): exit 0 if all
// pass, 3 if any fail, 1 if a policy fails to load.
func policyTest(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("policy test", flag.ContinueOnError)
	fs.SetOutput(stderr)
	var dirs dirList
	fs.Var(&dirs, "policy-dir", "a policy directory (repeatable)")
	inputFile := fs.String("input", "", "evaluate one decision input instead of running tests")
	noBaseline := fs.Bool("no-baseline", false, "leave the embedded baseline allow out (policy.baseline_allow: false)")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if *inputFile != "" {
		b, err := os.ReadFile(*inputFile)
		if err != nil {
			fmt.Fprintln(stderr, "bulwark: policy:", err)
			return 1
		}
		var in any
		if err := json.Unmarshal(b, &in); err != nil {
			fmt.Fprintln(stderr, "bulwark: policy:", err)
			return 1
		}
		e, err := policy.Load(dirs, !*noBaseline, 0)
		if err != nil {
			fmt.Fprintln(stderr, "bulwark: policy:", termsafe.String(err.Error()))
			return 1
		}
		d := e.Decide(context.Background(), in)
		out, _ := json.MarshalIndent(map[string]any{"decision": d.Outcome, "controls": d.Controls, "reason": d.Reason, "deny": d.Deny, "ask": d.Ask, "allow": d.Allow}, "", "  ")
		fmt.Fprintln(stdout, asciiJSON(out))
		return 0
	}
	results, err := policy.Test(context.Background(), dirs, !*noBaseline)
	if err != nil {
		fmt.Fprintln(stderr, "bulwark: policy:", termsafe.String(err.Error()))
		return 1
	}
	code := 0
	for _, r := range results {
		status := "PASS"
		if !r.Pass {
			status, code = "FAIL", 3
		}
		fmt.Fprintf(stdout, "%s %s %s\n", status, termsafe.String(r.Name), termsafe.String(r.Err))
	}
	fmt.Fprintf(stdout, "%d tests\n", len(results))
	if len(results) == 0 {
		return 3 // no tests is not a pass
	}
	return code
}
