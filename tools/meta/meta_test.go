package main

import (
	"archive/tar"
	"compress/gzip"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"go.yaml.in/yaml/v3"
)

func write(t *testing.T, root string, files map[string]string) {
	for name, body := range files {
		p := filepath.Join(root, name)
		os.MkdirAll(filepath.Dir(p), 0o755)
		if err := os.WriteFile(p, []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
}

const sha40 = "3d3c42e5aac5ba805825da76410c181273ba90b1"

// Verifies: NFR-001 (AC-25 runner labels and SHA pins; AC-23 timeouts)
func TestLabels(t *testing.T) {
	root := t.TempDir()
	write(t, root, map[string]string{".github/workflows/ci.yml": `on: [pull_request]
jobs:
  good:
    runs-on: ubuntu-24.04
    timeout-minutes: 10
    steps:
      - uses: actions/checkout@` + sha40 + `
      - uses: ./local-action
      - uses: docker://alpine@sha256:` + strings.Repeat("a", 64) + `
  matrix:
    strategy: {matrix: {os: [ubuntu-24.04, macos-15]}}
    runs-on: ${{ matrix.os }}
    timeout-minutes: 10
  badmatrix:
    strategy: {matrix: {os: [ubuntu-24.04, self-hosted]}}
    runs-on: ${{ matrix.os }}
    timeout-minutes: 10
  big:
    runs-on: ubuntu-latest-16-cores
    timeout-minutes: 10
    steps: [{uses: actions/checkout@v7}]
  slow:
    runs-on: ubuntu-24.04
    steps: [{uses: some/action@main}]
`})
	got := strings.Join(labels(root), "\n")
	for _, want := range []string{"job big: runner ubuntu-latest-16-cores", "job big: actions/checkout@v7 is not pinned", "job slow: PR jobs must set timeout-minutes: 10", "job slow: some/action@main is not pinned", "job badmatrix: runner self-hosted"} {
		if !strings.Contains(got, want) {
			t.Errorf("missing %q in:\n%s", want, got)
		}
	}
	if strings.Contains(got, "job good") || strings.Contains(got, "job matrix:") {
		t.Errorf("good job flagged:\n%s", got)
	}
}

// Verifies: NFR-002 (AC-26 coverage; AC-29 pending)
func TestCoverageAndPending(t *testing.T) {
	root := t.TempDir()
	write(t, root, map[string]string{
		"specs/001-a/spec.md":     "| Status | Done |\n| Traces to | FR-001, FR-002, NFR-003 |\n",
		"specs/002-b/spec.md":     "| Status | Ready |\n| Traces to | FR-009 |\n",
		"x/a_test.go":             "package x\n\nimport \"testing\"\n\n// Verifies: FR-001\nfunc TestNFR003Thing(t *testing.T) {}\n\nvar s = \"// Verifies: FR-002\"\n",
		"lab/scenarios/L-01.yaml": "runs:\n  - pending: spec-001\n  - pending: spec-002\n",
	})
	if got := coverage(root); len(got) != 1 || !strings.Contains(got[0], "FR-002") {
		t.Errorf("coverage: %v", got)
	}
	if got := pending(root); len(got) != 1 || !strings.Contains(got[0], "spec 001") {
		t.Errorf("pending: %v", got)
	}
}

func TestRepoPasses(t *testing.T) {
	for name, check := range map[string]func(string) []string{"labels": labels, "coverage": coverage, "pending": pending, "hidden": hidden} {
		if got := check("../.."); len(got) > 0 {
			t.Errorf("%s on this repo: %v", name, got)
		}
	}
}

// Verifies: NFR-003, NFR-014 (spec 001 AC-21 trace check, replaced by spec 012 AC-21: internet sockets on loopback only, per program)
func TestCheckTrace(t *testing.T) {
	good := `100   execve("/t/suite.test", ["suite.test"], 0x0 /* 9 vars */) = 0
100   clone3({flags=CLONE_VM|CLONE_VFORK, exit_signal=SIGCHLD, stack=0x1, stack_size=0x1}, 88 <unfinished ...>
200   execve("/t/bulwark-lab", ["bulwark-lab", "--http", "l02-weather"], 0x0 /* 9 vars */ <unfinished ...>
100   <... clone3 resumed>) = 200
200   <... execve resumed>) = 0
200   clone(child_stack=0x1, flags=CLONE_VM|CLONE_THREAD) = 201
201   socket(AF_INET, SOCK_STREAM|SOCK_CLOEXEC|SOCK_NONBLOCK, IPPROTO_IP) = 3
201   bind(3, {sa_family=AF_INET, sin_port=htons(0), sin_addr=inet_addr("127.0.0.1")}, 16) = 0
201   listen(3, 4096) = 0
201   bind(4, {sa_family=AF_INET6, sin6_port=htons(0), sin6_flowinfo=htonl(0), inet_pton(AF_INET6, "::1", &sin6_addr), sin6_scope_id=0}, 28) = 0
201   bind(5, {sa_family=AF_INET6, sin6_port=htons(0), sin6_flowinfo=htonl(0), inet_pton(AF_INET6, "::ffff:127.0.0.1", &sin6_addr), sin6_scope_id=0}, 28) = 0
100   vfork() = 300
300   execve("/t/bulwark", ["bulwark", "serve"], 0x0 /* 9 vars */) = 0
[pid   300] socket(AF_INET6, SOCK_STREAM|SOCK_CLOEXEC, IPPROTO_IP) = 4
[pid   300] connect(4, {sa_family=AF_INET6, sin6_port=htons(40000), sin6_flowinfo=htonl(0), inet_pton(AF_INET6, "::1", &sin6_addr), sin6_scope_id=0}, 28) = -1 EINPROGRESS
300   connect(5, {sa_family=AF_INET, sin_port=htons(40000), sin_addr=inet_addr("127.0.0.1")}, 16) = 0
300   socket(AF_UNIX, SOCK_STREAM, 0) = 6
300   connect(6, {sa_family=AF_UNIX, sun_path="/x"}, 110) = 0
300   socketpair(AF_INET, SOCK_STREAM, 0, [3, 4]) = -1 EOPNOTSUPP
300   sendto(7, "x", 1, 0, {sa_family=AF_NETLINK, nl_pid=0, nl_groups=00000000}, 12) = 1
300   execve("/usr/bin/nope", ["nope"], 0x0) = -1 ENOENT (No such file or directory)
300   socket(AF_INET, SOCK_DGRAM, IPPROTO_IP) = 8
`
	if got := checkTrace(good); got != nil {
		t.Errorf("loopback use flagged: %q", got)
	}
	for name, c := range map[string]struct{ line, want string }{
		"other program":       {`100   socket(AF_INET, SOCK_STREAM, IPPROTO_IP) = 9`, "suite.test created an internet socket"},
		"remote connect":      {`300   connect(5, {sa_family=AF_INET, sin_port=htons(443), sin_addr=inet_addr("198.51.100.7")}, 16) = 0`, "non-loopback"},
		"remote v6":           {`[pid 300] connect(5, {sa_family=AF_INET6, sin6_port=htons(443), inet_pton(AF_INET6, "2001:db8::1", &sin6_addr)}, 28) = 0`, "non-loopback"},
		"remote sendto":       {`200   sendto(5, "x", 1, 0, {sa_family=AF_INET, sin_port=htons(53), sin_addr=inet_addr("192.0.2.1")}, 16) = 1`, "non-loopback"},
		"remote sendmsg":      {`200   sendmsg(5, {msg_name={sa_family=AF_INET, sin_port=htons(53), sin_addr=inet_addr("192.0.2.1")}, msg_namelen=16}, 0) = 1`, "non-loopback"},
		"remote sendmmsg":     {`300   sendmmsg(3, [{msg_hdr={msg_name={sa_family=AF_INET, sin_port=htons(53), sin_addr=inet_addr("192.0.2.53")}, msg_namelen=16}, msg_len=29}], 1, 0) = 1`, "non-loopback"},
		"unreadable inet":     {`300   connect(5, {sa_family=AF_INET, sin_port=htons(443), sin_addr=something_new(...)}, 16) = 0`, "non-loopback"},
		"lab binds v6 widely": {`201   bind(5, {sa_family=AF_INET6, sin6_port=htons(0), inet_pton(AF_INET6, "::", &sin6_addr)}, 28) = 0`, "bulwark-lab bound"},
		"gateway binds":       {`300   bind(5, {sa_family=AF_INET, sin_port=htons(0), sin_addr=inet_addr("127.0.0.1")}, 16) = 0`, "bulwark bound"},
		"gateway listens":     {`300   listen(5, 128) = 0`, "bulwark listened"},
		"lab binds widely":    {`201   bind(5, {sa_family=AF_INET, sin_port=htons(0), sin_addr=inet_addr("0.0.0.0")}, 16) = 0`, "bulwark-lab bound"},
	} {
		if got := strings.Join(checkTrace(good+c.line+"\n"), "\n"); !strings.Contains(got, c.want) {
			t.Errorf("%s: %q", name, got)
		}
	}
	if got := checkTrace("1 execve(\"/b/bulwark-lab\", [], 0) = 0\n"); len(got) != 1 || !strings.Contains(got[0], "gateway") {
		t.Errorf("a trace without the gateway execve must fail: %v", got)
	}
	if checkTrace("1 socket(AF_UNIX, SOCK_STREAM, 0) = 3\n") == nil {
		t.Error("a trace without the lab execve must fail")
	}
}

// Verifies: FR-029 (spec 002 AC-34 hidden-character check)
func TestHiddenRunes(t *testing.T) {
	for in, want := range map[string]int{"plain\ttext\r\n": 0, "rlo\u202e": 1, "zwsp\u200b": 1, "tag\U000E0041": 1, "esc\x1b[": 1} {
		if got := hiddenRunes(in); got != want {
			t.Errorf("%q: %d, want %d", in, got, want)
		}
	}
}

// Verifies: FR-029 (T28 fixtures through hidden(): RLO, ZWSP, Tag, invalid UTF-8 plus RLO, plain)
func TestHiddenFiles(t *testing.T) {
	root := t.TempDir()
	write(t, root, map[string]string{"rlo.md": "a\u202eb", "zwsp.go": "x\u200by", "tag.txt": "\U000E0041", "mixed.txt": "\xff \u202e", "plain.md": "fine\n", "bin.dat": "\x00\u202e"})
	for _, c := range [][]string{{"init", "-q"}, {"add", "."}} {
		if out, err := exec.Command("git", append([]string{"-C", root}, c...)...).CombinedOutput(); err != nil {
			t.Fatal(string(out))
		}
	}
	got := strings.Join(hidden(root), "\n")
	for _, f := range []string{"rlo.md", "zwsp.go", "tag.txt", "mixed.txt"} {
		if !strings.Contains(got, f) {
			t.Errorf("%s not flagged:\n%s", f, got)
		}
	}
	if strings.Contains(got, "plain.md") || strings.Contains(got, "bin.dat") {
		t.Errorf("false positive:\n%s", got)
	}
}

// Verifies: FR-022 (spec 004 AC-20: a PR may not change both a lab payload and the analyzer rules)
func TestFrozen(t *testing.T) {
	if frozen([]string{"internal/analyzers/rules.yaml", "README.md"}) != "" || frozen([]string{"lab/servers/l01notes/payload.txt"}) != "" {
		t.Error("either alone is allowed")
	}
	if frozen([]string{"lab/servers/l01notes/payload.txt", "internal/analyzers/rules.yaml"}) == "" {
		t.Error("both in one PR must fail")
	}
}

// Verifies: FR-006 (spec 004 AC-19: changing the corpus baseline needs a baseline-change: line)
func TestBaselineChange(t *testing.T) {
	b := []string{"testdata/corpora/baseline.json"}
	if baselineChange([]string{"README.md"}, "") != "" || baselineChange(b, "fix\n\nbaseline-change: new rule for X\n") != "" {
		t.Error("allowed changes rejected")
	}
	if baselineChange(b, "just rules") == "" || baselineChange(b, "baseline-change:") == "" {
		t.Error("a baseline change needs a reason")
	}
}

// Verifies: NFR-008, NFR-009, NFR-010 (spec 001 AC-22 to AC-24: the suite runs twice and compares results; PR jobs are capped at 10 minutes; Linux and macOS run on every PR)
func TestWorkflows(t *testing.T) {
	var wf struct {
		On   map[string]any `yaml:"on"`
		Jobs map[string]struct {
			RunsOn  string `yaml:"runs-on"`
			Timeout int    `yaml:"timeout-minutes"`
			Steps   []struct {
				Run string `yaml:"run"`
			} `yaml:"steps"`
		} `yaml:"jobs"`
	}
	for _, name := range []string{"suite.yml", "ci.yml"} {
		b, err := os.ReadFile("../../.github/workflows/" + name)
		if err != nil {
			t.Fatal(err)
		}
		if err := yaml.Unmarshal(b, &wf); err != nil {
			t.Fatal(err)
		}
		if _, ok := wf.On["pull_request"]; !ok {
			t.Errorf("%s does not run on pull requests", name)
		}
		for job, j := range wf.Jobs {
			if j.Timeout == 0 || j.Timeout > 10 {
				t.Errorf("%s job %s: timeout-minutes %d, want <= 10 (NFR-009)", name, job, j.Timeout)
			}
		}
		if name != "suite.yml" {
			continue
		}
		oses, compare := map[string]bool{}, false
		for _, j := range wf.Jobs {
			oses[strings.SplitN(j.RunsOn, "-", 2)[0]] = true
			for _, s := range j.Steps {
				compare = compare || strings.Contains(s.Run, "ci-summary\" -compare")
			}
		}
		if !oses["ubuntu"] || !oses["macos"] {
			t.Errorf("suite.yml runs on %v, want Linux and macOS (NFR-010)", oses)
		}
		if !compare {
			t.Error("suite.yml does not compare two suite runs (NFR-008)")
		}
	}
}

func tgz(t *testing.T, names ...string) string {
	p := filepath.Join(t.TempDir(), "a.tar.gz")
	f, _ := os.Create(p)
	gz := gzip.NewWriter(f)
	tw := tar.NewWriter(gz)
	for _, n := range names {
		tw.WriteHeader(&tar.Header{Name: n, Mode: 0o644, Size: 1})
		tw.Write([]byte("x"))
	}
	tw.Close()
	gz.Close()
	f.Close()
	return p
}

// Verifies: FR-007 (spec 008 AC-4, T-L2: each archive holds exactly what it may)
func TestArchiveCheck(t *testing.T) {
	if bad := archiveCheck("user", tgz(t, "bulwark", "LICENSE", "README.md")); bad != "" {
		t.Error(bad)
	}
	if archiveCheck("user", tgz(t, "bulwark", "LICENSE", "README.md", "bulwark-lab")) == "" {
		t.Error("lab code in the user archive must fail")
	}
	if archiveCheck("user", tgz(t, "bulwark", "LICENSE")) == "" {
		t.Error("a missing README must fail")
	}
	if bad := archiveCheck("demo", tgz(t, "bulwark", "bulwark-lab", "demo.sh", "LICENSE", "lab/scenarios/L-01.yaml", "lab/scenarios/allowlist.yaml", "lab/policies/l01-fs-workspace-only.rego.tmpl")); bad != "" {
		t.Error(bad)
	}
	if archiveCheck("demo", tgz(t, "bulwark", "bulwark-lab", "demo.sh", "lab/scenarios/L-01.yaml", "lab/scenarios/allowlist.yaml", "internal/x.go")) == "" {
		t.Error("source files in the demo archive must fail")
	}
}

// Verifies: NFR-011, NFR-012, NFR-015 (spec 008: the README quickstart is scripted in CI; releases carry
// SBOMs, keyless signatures and attestations; govulncheck, dependency review and a secret scan run in CI)
func TestReleasePipeline(t *testing.T) {
	read := func(p string) string {
		b, err := os.ReadFile("../../" + p)
		if err != nil {
			t.Fatal(err)
		}
		return string(b)
	}
	readme, release, ci, gr := read("README.md"), read(".github/workflows/release.yml"), read(".github/workflows/ci.yml"), read(".goreleaser.yaml")
	for what, ok := range map[string]bool{
		"NFR-011: README quickstart markers":              strings.Contains(readme, "<!-- quickstart:begin -->") && strings.Contains(readme, "<!-- quickstart:end -->") && strings.Contains(readme, "./demo.sh"),
		"NFR-011: the release runs the README's commands": strings.Contains(release, "quickstart:begin") && strings.Contains(release, "download:begin"),
		"NFR-011: every PR runs the demo archive":         strings.Contains(ci, `demo/demo.sh" --results`),
		"NFR-012: an SBOM per archive":                    strings.Contains(gr, "sboms:") && strings.Contains(gr, "artifacts: archive"),
		"NFR-012: keyless cosign signature with a bundle": strings.Contains(gr, "cmd: cosign") && strings.Contains(gr, "--bundle="),
		"NFR-012: build attestations":                     strings.Contains(release, "actions/attest-build-provenance@"),
		"NFR-012: the draft is verified before publish":   strings.Contains(release, "cosign verify-blob") || strings.Contains(readme, "cosign verify-blob"),
		"NFR-015: govulncheck on PRs and releases":        strings.Contains(ci, "govulncheck@") && strings.Contains(release, "govulncheck@"),
		"NFR-015: dependency review":                      strings.Contains(ci, "actions/dependency-review-action@"),
		"NFR-015: secret scan with the allowlist":         strings.Contains(ci, "gitleaks/v8@") && strings.Contains(ci, "--config .gitleaks.toml"),
	} {
		if !ok {
			t.Error(what)
		}
	}
	var wf struct {
		Permissions map[string]string `yaml:"permissions"`
		Jobs        map[string]struct {
			Permissions map[string]string `yaml:"permissions"`
		} `yaml:"jobs"`
	}
	if err := yaml.Unmarshal([]byte(release), &wf); err != nil {
		t.Fatal(err)
	}
	if wf.Permissions["contents"] != "read" {
		t.Error("release.yml default permissions must be contents: read")
	}
	for job, j := range wf.Jobs { // only the release job signs; only release and publish write
		if j.Permissions["id-token"] == "write" && job != "release" {
			t.Errorf("job %s has id-token: write", job)
		}
		if j.Permissions["contents"] == "write" && job != "release" && job != "publish" {
			t.Errorf("job %s has contents: write", job)
		}
	}
}

// Verifies: NFR-012 (spec 008 AC-8: both identity checks in the README accept this repository's release
// workflow at a tag, in either capitalization of its name, and nothing else)
func TestReleaseIdentityRegex(t *testing.T) {
	b, err := os.ReadFile("../../README.md")
	if err != nil {
		t.Fatal(err)
	}
	found := regexp.MustCompile(`(?:--certificate-identity-regexp|--cert-identity-regex) '([^']+)'`).FindAllStringSubmatch(string(b), -1)
	if len(found) != 2 {
		t.Fatalf("want the cosign and gh identity checks, found %d", len(found))
	}
	for _, m := range found {
		re := regexp.MustCompile(m[1])
		for san, want := range map[string]bool{
			"https://github.com/1337-llama/robust-mcp-bulwark/.github/workflows/release.yml@refs/tags/v0.1.0-rc.1": true, // rc.1, signed before the rename
			"https://github.com/1337-llama/Robust-MCP-Bulwark/.github/workflows/release.yml@refs/tags/v0.1.0":      true,
			"https://github.com/1337-llama/Robust-MCP-Bulwark/.github/workflows/release.yml@refs/heads/main":       false,
			"https://github.com/1337-llama/Robust-MCP-Bulwark/.github/workflows/ci.yml@refs/tags/v0.1.0":           false,
			"https://github.com/someone-else/Robust-MCP-Bulwark/.github/workflows/release.yml@refs/tags/v0.1.0":    false,
		} {
			if re.MatchString(san) != want {
				t.Errorf("%s vs %s: want %v", m[1], san, want)
			}
		}
	}
}
