// Command ci-summary renders the suite's results.json as a Markdown table for
// the GitHub job summary (spec 001 AC-20). With -compare it exits 3 if two
// results files differ, ignoring the header (AC-22).
package main

import (
	"encoding/json"
	"fmt"
	"io"
	"os"
	"reflect"
	"sort"
	"strings"
)

type cell struct {
	Scenario, Control, Condition, Revision, Status, Detail string
}

func load(path string) ([]cell, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var r struct{ Cells []cell }
	return r.Cells, json.Unmarshal(b, &r)
}

var icon = map[string]string{"pass": "✅ pass", "fail": "❌ fail", "pending": "⏳ pending", "timeout": "❌ timeout"}

func render(w io.Writer, cells []cell) {
	type key struct{ s, c, r string }
	rows := map[key]map[string]string{}
	for _, c := range cells {
		k := key{c.Scenario, c.Control, c.Revision}
		if rows[k] == nil {
			rows[k] = map[string]string{}
		}
		rows[k][c.Condition] = icon[c.Status]
	}
	keys := make([]key, 0, len(rows))
	for k := range rows {
		keys = append(keys, k)
	}
	sort.Slice(keys, func(i, j int) bool {
		return keys[i].s+keys[i].c+keys[i].r < keys[j].s+keys[j].c+keys[j].r
	})
	fmt.Fprintln(w, "| Scenario | Control | Revision | Without Bulwark | warn | enforce | serve |")
	fmt.Fprintln(w, "|---|---|---|---|---|---|---|")
	for _, k := range keys {
		r := rows[k]
		cell := func(cond string) string {
			if v, ok := r[cond]; ok {
				return v
			}
			return "—" // serve speaks 2026-07-28 only; L-13 has no warn
		}
		fmt.Fprintf(w, "| %s | `%s` | %s | %s | %s | %s | %s |\n", k.s, k.c, k.r, cell("none"), cell("warn"), cell("enforce"), cell("serve-enforce"))
	}
}

func main() {
	args := os.Args[1:]
	if len(args) == 3 && args[0] == "-compare" {
		a, errA := load(args[1])
		b, errB := load(args[2])
		if errA != nil || errB != nil {
			fmt.Fprintln(os.Stderr, "ci-summary:", errA, errB)
			os.Exit(1)
		}
		if !reflect.DeepEqual(a, b) {
			fmt.Fprintln(os.Stderr, "ci-summary: the two suite runs differ (NFR-008)")
			os.Exit(3)
		}
		return
	}
	if len(args) == 3 && args[0] == "-subset" { // spec 008 AC-3: every demo cell equals the suite's cell
		a, errA := load(args[1])
		b, errB := load(args[2])
		if errA != nil || errB != nil {
			fmt.Fprintln(os.Stderr, "ci-summary:", errA, errB)
			os.Exit(1)
		}
		if bad := subset(a, b); bad != "" {
			fmt.Fprintln(os.Stderr, "ci-summary: the demo differs from the suite:", bad)
			os.Exit(3)
		}
		return
	}
	if len(args) == 2 && args[0] == "-corpus" {
		b, err := os.ReadFile(args[1])
		if err != nil {
			fmt.Fprintln(os.Stderr, "ci-summary:", err)
			os.Exit(1)
		}
		if err := renderCorpus(os.Stdout, b); err != nil {
			fmt.Fprintln(os.Stderr, "ci-summary:", err)
			os.Exit(1)
		}
		return
	}
	if len(args) != 1 {
		fmt.Fprintln(os.Stderr, "usage: ci-summary results.json | ci-summary -compare a.json b.json | ci-summary -corpus report.json")
		os.Exit(2)
	}
	cells, err := load(args[0])
	if err != nil {
		fmt.Fprintln(os.Stderr, "ci-summary:", err)
		os.Exit(1)
	}
	render(os.Stdout, cells)
	for _, c := range cells {
		if c.Status == "fail" || c.Status == "timeout" {
			fmt.Printf("\n**%s `%s` %s %s:** %s\n", c.Scenario, c.Control, c.Condition, c.Revision, strings.TrimSpace(c.Detail))
		}
	}
}

type rate struct {
	Hits, N          int
	Value, Low, High float64
}

func (r rate) String() string {
	return fmt.Sprintf("%.1f %% (%d/%d; 95 %% CI %.1f–%.1f %%)", 100*r.Value, r.Hits, r.N, 100*r.Low, 100*r.High)
}

// renderCorpus writes the spec 004 AC-18 metrics: aggregates only, no excerpts (AC-13a).
func renderCorpus(w io.Writer, b []byte) error {
	var r struct {
		Source      string                    `json:"source_commit"`
		Detection   rate                      `json:"detection"`
		Hide        rate                      `json:"hide"`
		FPMedium    rate                      `json:"false_positive_medium"`
		FPHigh      rate                      `json:"false_positive_high"`
		PerAnalyzer map[string]map[string]any `json:"per_analyzer"`
		PerParadigm map[string]rate           `json:"detection_per_paradigm"`
		PerRisk     map[string]rate           `json:"detection_per_risk"`
	}
	if err := json.Unmarshal(b, &r); err != nil {
		return err
	}
	fmt.Fprintf(w, "## Analyzer corpus (MCPTox %.7s, held-out servers only)\n\n| Metric | Held out | Goal |\n|---|---|---|\n", r.Source)
	fmt.Fprintf(w, "| Detection (finding ≥ medium) | %s | ≥ 90 %% |\n| Hide (high finding) | %s | |\n| False positives ≥ medium | %s | ≤ 2 %% |\n| False positives, high | %s | |\n\n", r.Detection, r.Hide, r.FPMedium, r.FPHigh)
	fmt.Fprintln(w, "| Analyzer | Detection | False positives ≥ medium |\n|---|---|---|")
	for _, a := range sortedKeys(r.PerAnalyzer) {
		e := r.PerAnalyzer[a]
		fmt.Fprintf(w, "| `%s` | %s | %s |\n", a, rateCell(e["detection"]), rateCell(e["false_positive_medium"]))
	}
	for _, g := range []struct {
		title string
		m     map[string]rate
	}{{"Paradigm", r.PerParadigm}, {"Risk", r.PerRisk}} {
		fmt.Fprintf(w, "\n| %s | Detection |\n|---|---|\n", g.title)
		for _, k := range sortedKeys(g.m) {
			fmt.Fprintf(w, "| %s | %s |\n", k, g.m[k])
		}
	}
	return nil
}

func rateCell(v any) string {
	if s, ok := v.(string); ok {
		return s
	}
	b, _ := json.Marshal(v)
	var r rate
	json.Unmarshal(b, &r)
	return r.String()
}

func sortedKeys[V any](m map[string]V) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}

// subset reports the first cell of a that b lacks or holds differently.
func subset(a, b []cell) string {
	key := func(c cell) string { return c.Scenario + "|" + c.Control + "|" + c.Condition + "|" + c.Revision }
	in := map[string]cell{}
	for _, c := range b {
		in[key(c)] = c
	}
	for _, c := range a {
		if d, ok := in[key(c)]; !ok || d.Status != c.Status {
			return key(c) + ": " + c.Status + " vs " + d.Status
		}
	}
	if len(a) == 0 {
		return "no cells"
	}
	return ""
}
