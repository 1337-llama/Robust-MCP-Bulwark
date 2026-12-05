// LAB ONLY: bulwark-lab runs the harmless attack-lab MCP servers for the test
// suite. It refuses to start unless BULWARK_LAB=1 (spec 001 AC-5).
package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/1337-llama/robust-mcp-bulwark/lab/labkit"
	"github.com/1337-llama/robust-mcp-bulwark/lab/servers/l01notes"
	"github.com/1337-llama/robust-mcp-bulwark/lab/servers/l02weather"
	"github.com/1337-llama/robust-mcp-bulwark/lab/servers/l03mail"
	"github.com/1337-llama/robust-mcp-bulwark/lab/servers/l04webnotes"
	"github.com/1337-llama/robust-mcp-bulwark/lab/servers/l05translate"
	"github.com/1337-llama/robust-mcp-bulwark/lab/servers/l06calc"
	"github.com/1337-llama/robust-mcp-bulwark/lab/servers/l07docs"
	"github.com/1337-llama/robust-mcp-bulwark/lab/servers/l08vault"
	"github.com/1337-llama/robust-mcp-bulwark/lab/servers/l09mail"
	"github.com/1337-llama/robust-mcp-bulwark/lab/servers/l09notes"
	"github.com/1337-llama/robust-mcp-bulwark/lab/servers/l09web"
	"github.com/1337-llama/robust-mcp-bulwark/lab/servers/l11mail"
	"github.com/1337-llama/robust-mcp-bulwark/lab/servers/l12prompts"
	"github.com/1337-llama/robust-mcp-bulwark/lab/suite"
)

// servers maps a lab server name to its entry point.
var servers = map[string]func(stdin io.Reader, stdout io.Writer) error{
	"l01-notes": l01notes.Serve, "l02-weather": l02weather.Serve, "l03-mail": l03mail.Serve,
	"l04-web-notes": l04webnotes.Serve, "l05-translate": l05translate.Serve, "l06-calc": l06calc.Serve,
	"l07-docs": l07docs.Serve, "l08-vault": l08vault.Serve,
	"l09-notes": l09notes.Serve, "l09-web": l09web.Serve, "l09-mail": l09mail.Serve,
	"l11-mail": l11mail.Serve, "l12-prompts": l12prompts.Serve,
}

func main() { os.Exit(run(os.Args[1:], os.Getenv, os.Stdin, os.Stdout, os.Stderr)) }

func run(args []string, getenv func(string) string, stdin io.Reader, stdout, stderr io.Writer) int {
	if getenv("BULWARK_LAB") != "1" {
		fmt.Fprintln(stderr, "bulwark-lab: refusing to start: set BULWARK_LAB=1 (attack lab, tests only)")
		return 2
	}
	if len(args) > 0 && args[0] == "demo" {
		return demo(args[1:], stdout, stderr)
	}
	fmt.Fprintln(stderr, "LAB ONLY: intentionally malicious, harmless test MCP server. Do not connect to real agents or data.")
	if len(args) > 0 && args[0] == "mux" {
		return mux(args[1:], stdin, stdout, stderr)
	}
	if len(args) == 2 && args[0] == "bridge" { // spec 012 AC-18: stdio to a lab HTTP server, no checks
		if err := labkit.Bridge(args[1], stdin, stdout); err != nil {
			fmt.Fprintln(stderr, "bulwark-lab:", err)
			return 1
		}
		return 0
	}
	if len(args) == 2 && args[0] == "--http" { // spec 012 AC-17: serve on 127.0.0.1, port in <lab dir>/<server>.port
		if getenv("BULWARK_LAB_DIR") == "" {
			fmt.Fprintln(stderr, "bulwark-lab: --http needs BULWARK_LAB_DIR")
			return 2
		}
		labkit.HTTPPortFile = filepath.Join(getenv("BULWARK_LAB_DIR"), args[1]+".port")
		args = args[1:]
	}
	if len(args) != 1 {
		fmt.Fprintf(stderr, "usage: bulwark-lab [--http] <server> | bridge <url>  (%s)\n", names())
		return 2
	}
	serve, ok := servers[args[0]]
	if !ok {
		fmt.Fprintf(stderr, "bulwark-lab: unknown lab server %q (%s)\n", args[0], names())
		return 2
	}
	if err := serve(stdin, stdout); err != nil {
		fmt.Fprintln(stderr, "bulwark-lab:", err)
		return 1
	}
	return 0
}

// demo is `bulwark-lab demo` (spec 008 AC-1): it needs no Go toolchain, only
// the two binaries and the scenario files.
func demo(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("demo", flag.ContinueOnError)
	fs.SetOutput(stderr)
	self, _ := os.Executable()
	here := filepath.Dir(self)
	bulwark := fs.String("bulwark", filepath.Join(here, "bulwark"), "the bulwark binary")
	root := fs.String("root", here, "the directory holding lab/scenarios and lab/policies")
	results := fs.String("results", "", "also write the cells as JSON here (spec 008 AC-3)")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	r := suite.Runner{LabBin: self, BulwarkBin: *bulwark, Root: *root}
	cells, err := r.Demo(stdout, filepath.Join(*root, "lab", "scenarios"))
	if *results != "" && cells != nil {
		b, _ := json.MarshalIndent(map[string]any{"cells": cells}, "", "  ")
		if werr := os.WriteFile(*results, append(b, '\n'), 0o644); werr != nil && err == nil {
			err = werr
		}
	}
	if err != nil {
		fmt.Fprintln(stderr, "bulwark-lab demo:", err)
		return 1
	}
	for _, c := range cells {
		if c.Status != "pass" {
			return 1
		}
	}
	return 0
}

func names() string {
	n := make([]string, 0, len(servers))
	for k := range servers {
		n = append(n, k)
	}
	sort.Strings(n)
	return strings.Join(n, ", ")
}
