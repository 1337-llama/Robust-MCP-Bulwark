// LAB ONLY: run setup for warn and enforce cells (spec 001 AC-27): pin
// seeding and a configuration that enables only the run's control.
package suite

import (
	"strings"

	"github.com/1337-llama/robust-mcp-bulwark/internal/registry"
	"github.com/1337-llama/robust-mcp-bulwark/lab/manifest"
)

// ObservationSteps is the observation pass: the server's initial metadata
// and tool definitions, before any call can change them (plan.md step 2).
func ObservationSteps() []manifest.Step {
	return []manifest.Step{{Discover: &struct{}{}}, {ListTools: &struct{}{}}}
}

// Seed removes from a learn-pass pin store every pin the run's setup does not
// approve. shortcut: spec 005 AC-18 replaces this with an observation pass in
// warn mode plus `bulwark tools approve --fingerprint`.
func Seed(storePath string, s manifest.Setup) error {
	return registry.Store{Path: storePath}.Update(func(f *registry.File) error {
		for name := range f.Tools {
			if !s.Approve.Approves(name) {
				delete(f.Tools, name)
			}
		}
		if s.ApproveMetadata != nil && !*s.ApproveMetadata {
			f.Metadata = nil
		}
		return nil
	})
}

// Config returns a configuration that enables only the run's control (plan.md table).
func Config(control string) string {
	analyzers, requests, mrtr := "[]", "audit", "audit"
	switch kind, rest, _ := strings.Cut(control, ":"); kind {
	case "analyzer":
		analyzers = "[" + strings.TrimSuffix(rest, "/*") + "]"
	case "secrets":
		requests = "deny"
	case "mrtr":
		mrtr = "enforce"
	}
	return "version: 1\nanalyzers: {enabled: " + analyzers + "}\nsecrets: {requests: " + requests + ", results: audit}\nmrtr: {mode: " + mrtr + "}\n"
}
