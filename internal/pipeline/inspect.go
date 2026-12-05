package pipeline

import (
	"context"

	"github.com/1337-llama/robust-mcp-bulwark/internal/analyzers"
	"github.com/1337-llama/robust-mcp-bulwark/internal/jsonrpc"
)

// Inspect runs the analyzers on the channels that are recorded but never
// blocked (spec 004 AC-11, AR-8): prompts (CH-4), resources (CH-5), MRTR input
// requests (CH-6), and legacy server requests (CH-7).
type Inspect struct{ Analyzers *analyzers.Set }

func (Inspect) Name() string { return "inspect" }

// prompts/list is analyzed per prompt by the pin check (spec 014 AC-4), so not here.
var inspected = map[string]string{"prompts/get": "CH-4", "resources/list": "CH-5", "resources/templates/list": "CH-5"}

func (i Inspect) Match(m *jsonrpc.Message, d Direction, s *Session) bool {
	if i.Analyzers == nil || d != ServerToClient {
		return false
	}
	switch m.Kind {
	case jsonrpc.Request:
		return true // CH-7
	case jsonrpc.Response:
		rt := m.Root.Get("result").Get("resultType")
		return inspected[s.Method] != "" || (rt != nil && rt.Kind == jsonrpc.String && rt.Str == "input_required")
	}
	return false
}

func (i Inspect) Handle(_ context.Context, m *jsonrpc.Message, _ Direction, s *Session) (Verdict, *jsonrpc.Message, []Finding, []string, error) {
	var fs []analyzers.Finding
	var prefix string
	switch result := m.Root.Get("result"); {
	case m.Kind == jsonrpc.Request:
		fs, prefix = i.Analyzers.AnalyzeInputRequests("CH-7", m.Root), ""
	case inspected[s.Method] != "":
		fs, prefix = i.Analyzers.Analyze(inspected[s.Method], result, nil, ""), "/result"
	default:
		fs, prefix = i.Analyzers.AnalyzeInputRequests("CH-6", result.Get("inputRequests")), "/result/inputRequests"
	}
	var out []Finding
	for _, f := range fs {
		out = append(out, fromAnalyzer(f, prefix))
	}
	return Forward, m, out, nil, nil // findings only: these channels never block
}
