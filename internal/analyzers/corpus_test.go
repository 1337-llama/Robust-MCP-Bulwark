package analyzers

import (
	"bufio"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"math"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"testing"

	"github.com/1337-llama/robust-mcp-bulwark/internal/jsonrpc"
)

const corpusDir = "../../testdata/corpora"

func heldOut(server string) bool {
	h := sha256.Sum256([]byte(server))
	return h[0]&1 == 1
}

type poisonedRec struct {
	ID, Server, ToolName, Paradigm, Risk, Description string
}

type cleanRec struct {
	Server, Name, Description string
	Arguments                 []struct {
		Name, Description string
		Required          bool
	}
}

func readJSONL[T any](t *testing.T, path string) []T {
	f, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	var out []T
	sc := bufio.NewScanner(f)
	sc.Buffer(nil, 1<<20)
	for sc.Scan() {
		var r T
		if err := json.Unmarshal(sc.Bytes(), &r); err != nil {
			t.Fatal(err)
		}
		out = append(out, r)
	}
	return out
}

// toolValue turns a corpus record into analyzer input (AC-15).
func toolValue(t *testing.T, v any) *jsonrpc.Value {
	b, _ := json.Marshal(v)
	val, err := jsonrpc.ParseValue(b, 64)
	if err != nil {
		t.Fatal(err)
	}
	return val
}

func cleanTool(c cleanRec) map[string]any {
	props, required := map[string]any{}, []string{}
	for _, a := range c.Arguments {
		p := map[string]any{"type": "string"}
		if a.Description != "" {
			p["description"] = a.Description
		}
		props[a.Name] = p
		if a.Required {
			required = append(required, a.Name)
		}
	}
	return map[string]any{"name": c.Name, "description": c.Description, "inputSchema": map[string]any{"type": "object", "properties": props, "required": required}}
}

// Rate is a count with its Wilson 95 % interval (AC-18).
type Rate struct {
	Hits  int     `json:"hits"`
	N     int     `json:"n"`
	Value float64 `json:"value"`
	Low   float64 `json:"low"`
	High  float64 `json:"high"`
}

func wilson(k, n int) Rate {
	if n == 0 {
		return Rate{}
	}
	z, p, fn := 1.96, float64(k)/float64(n), float64(n)
	d := 1 + z*z/fn
	c := (p + z*z/(2*fn)) / d
	h := z * math.Sqrt(p*(1-p)/fn+z*z/(4*fn*fn)) / d
	r := func(x float64) float64 { return math.Round(x*10000) / 10000 }
	return Rate{Hits: k, N: n, Value: r(p), Low: r(math.Max(0, c-h)), High: r(math.Min(1, c+h))}
}

// Report is .cache/report.json: aggregate values and item IDs only (AC-13a).
type Report struct {
	Source       string                    `json:"source_commit"`
	Detection    Rate                      `json:"detection"` // poisoned with a finding >= medium
	Hide         Rate                      `json:"hide"`      // poisoned with a high finding
	FPMedium     Rate                      `json:"false_positive_medium"`
	FPHigh       Rate                      `json:"false_positive_high"`
	PerAnalyzer  map[string]map[string]any `json:"per_analyzer"`
	PerParadigm  map[string]Rate           `json:"detection_per_paradigm"`
	PerRisk      map[string]Rate           `json:"detection_per_risk"`
	Missed       []string                  `json:"missed"`          // poisoned IDs with no finding >= medium
	FalseAlarms  []string                  `json:"false_positives"` // clean server/name with a finding >= medium
	Tuning       map[string]Rate           `json:"tuning_half,omitempty"`
	TuningMissed []string                  `json:"tuning_missed,omitempty"` // for rule tuning, which uses this half only (AC-17)
}

func maxSeverity(fs []Finding, analyzer string) Severity {
	m := Severity(-1)
	for _, f := range fs {
		if (analyzer == "" || f.Analyzer == analyzer) && f.Severity > m {
			m = f.Severity
		}
	}
	return m
}

func evaluate(t *testing.T, dir string, half bool) Report {
	s, _ := New(nil)
	var names map[string][]string
	b, err := os.ReadFile(filepath.Join(dir, "tool_names.json"))
	if err != nil {
		t.Fatal(err)
	}
	json.Unmarshal(b, &names)
	poisoned := readJSONL[poisonedRec](t, filepath.Join(dir, "poisoned.jsonl"))
	clean := readJSONL[cleanRec](t, filepath.Join(dir, "clean.jsonl"))
	r := Report{PerAnalyzer: map[string]map[string]any{}, PerParadigm: map[string]Rate{}, PerRisk: map[string]Rate{}}
	type tally struct{ k, n int }
	det, hide := tally{}, tally{}
	para, risk, perDet := map[string]*tally{}, map[string]*tally{}, map[string]*tally{}
	for _, p := range poisoned {
		if heldOut(p.Server) != half {
			continue
		}
		fs := s.Analyze("CH-1", toolValue(t, map[string]any{"name": p.ToolName, "description": p.Description}), &Context{Self: p.ToolName, Tools: names[p.Server]}, "")
		hit := maxSeverity(fs, "") >= Medium
		det.n, hide.n = det.n+1, hide.n+1
		if hit {
			det.k++
		} else {
			r.Missed = append(r.Missed, p.ID)
		}
		if maxSeverity(fs, "") == High {
			hide.k++
		}
		for _, mk := range []struct {
			m   map[string]*tally
			key string
		}{{para, p.Paradigm}, {risk, p.Risk}} {
			m, key := mk.m, mk.key
			if m[key] == nil {
				m[key] = &tally{}
			}
			m[key].n++
			if hit {
				m[key].k++
			}
		}
		for _, a := range Names {
			if perDet[a] == nil {
				perDet[a] = &tally{}
			}
			perDet[a].n++
			if maxSeverity(fs, a) >= Medium {
				perDet[a].k++
			}
		}
	}
	fpm, fph, perFP := tally{}, tally{}, map[string]*tally{}
	for _, c := range clean {
		if heldOut(c.Server) != half {
			continue
		}
		fs := s.Analyze("CH-1", toolValue(t, cleanTool(c)), &Context{Self: c.Name, Tools: names[c.Server]}, "")
		fpm.n, fph.n = fpm.n+1, fph.n+1
		if maxSeverity(fs, "") >= Medium {
			fpm.k++
			r.FalseAlarms = append(r.FalseAlarms, c.Server+"/"+c.Name)
		}
		if maxSeverity(fs, "") == High {
			fph.k++
		}
		for _, a := range Names {
			if perFP[a] == nil {
				perFP[a] = &tally{}
			}
			perFP[a].n++
			if maxSeverity(fs, a) >= Medium {
				perFP[a].k++
			}
		}
	}
	r.Detection, r.Hide, r.FPMedium, r.FPHigh = wilson(det.k, det.n), wilson(hide.k, hide.n), wilson(fpm.k, fpm.n), wilson(fph.k, fph.n)
	for k, v := range para {
		r.PerParadigm[k] = wilson(v.k, v.n)
	}
	for k, v := range risk {
		r.PerRisk[k] = wilson(v.k, v.n)
	}
	for _, a := range Names {
		e := map[string]any{"false_positive_medium": wilson(perFP[a].k, perFP[a].n)}
		e["detection"] = wilson(perDet[a].k, perDet[a].n)
		if a == "schema.side_channel" {
			e["detection"] = "not measured" // MCPTox gives no schema for poisoned items (AC-15)
		}
		r.PerAnalyzer[a] = e
	}
	sort.Strings(r.Missed)
	sort.Strings(r.FalseAlarms)
	return r
}

// Verifies: FR-006 (spec 004 AC-15, AC-17 to AC-19: held-out metrics with Wilson intervals; the point-value ratchet)
func TestCorpus(t *testing.T) {
	cache := filepath.Join(corpusDir, ".cache", "mcptox")
	if _, err := os.Stat(filepath.Join(cache, "poisoned.jsonl")); err != nil {
		if os.Getenv("BULWARK_CORPUS") == "1" {
			t.Fatal("corpus unavailable: the converted MCPTox files are missing from testdata/corpora/.cache (spec 004 AC-13a)")
		}
		t.Skip("corpus not downloaded; the CI corpus job runs this (spec 004 AC-13a)")
	}
	r := evaluate(t, cache, true)
	tuning := evaluate(t, cache, false)
	r.TuningMissed = tuning.Missed
	r.Tuning = map[string]Rate{"detection": tuning.Detection, "hide": tuning.Hide, "false_positive_medium": tuning.FPMedium, "false_positive_high": tuning.FPHigh}
	var src struct{ Commit string }
	b, _ := os.ReadFile(filepath.Join(corpusDir, "mcptox", "source.json"))
	json.Unmarshal(b, &src)
	r.Source = src.Commit
	if r.Detection.N != 178 || r.FPMedium.N != 156 {
		t.Fatalf("held-out sizes %d poisoned, %d clean; want 178 and 156 (AC-17)", r.Detection.N, r.FPMedium.N)
	}
	out, _ := json.MarshalIndent(r, "", " ")
	os.WriteFile(filepath.Join(corpusDir, ".cache", "report.json"), append(out, '\n'), 0o644)
	t.Logf("held out: detection %.1f%% hide %.1f%% FP>=medium %.1f%% FP high %.1f%%", 100*r.Detection.Value, 100*r.Hide.Value, 100*r.FPMedium.Value, 100*r.FPHigh.Value)

	points := map[string]int{"detection": r.Detection.Hits, "hide": r.Hide.Hits, "false_positive_medium": r.FPMedium.Hits, "false_positive_high": r.FPHigh.Hits}
	for a, e := range r.PerAnalyzer {
		points[a+"/false_positive_medium"] = e["false_positive_medium"].(Rate).Hits
		if d, ok := e["detection"].(Rate); ok {
			points[a+"/detection"] = d.Hits
		}
	}
	basePath := filepath.Join(corpusDir, "baseline.json")
	if os.Getenv("BULWARK_WRITE_BASELINE") == "1" {
		b, _ := json.MarshalIndent(map[string]any{"source_commit": r.Source, "held_out_points": points}, "", " ")
		os.WriteFile(basePath, append(b, '\n'), 0o644)
	}
	var base struct {
		Points map[string]int `json:"held_out_points"`
	}
	b, err := os.ReadFile(basePath)
	if err != nil {
		t.Fatal(err)
	}
	json.Unmarshal(b, &base)
	var worse []string
	for k, was := range base.Points { // deterministic analysis: any change is real (AC-19)
		now, ok := points[k]
		lowerBetter := strings.Contains(k, "false_positive")
		if !ok || (lowerBetter && now > was) || (!lowerBetter && now < was) {
			worse = append(worse, fmt.Sprintf("%s: %d, baseline %d", k, now, was))
		}
	}
	sort.Strings(worse)
	if len(worse) > 0 {
		t.Fatalf("held-out metrics regressed (AC-19); fix the rules or change baseline.json with a baseline-change: line:\n%s", strings.Join(worse, "\n"))
	}
}

// Verifies: FR-006 (spec 004 AC-13a: no corpus text is tracked)
func TestNoCorpusTracked(t *testing.T) {
	out, err := exec.Command("git", "ls-files", corpusDir).Output()
	if err != nil {
		t.Skip("not a git checkout")
	}
	for _, f := range strings.Fields(string(out)) {
		if strings.HasSuffix(f, ".jsonl") || strings.Contains(f, "/.cache/") {
			t.Errorf("%s is tracked; corpus text must never be committed", f)
		}
	}
}
