package main

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/1337-llama/robust-mcp-bulwark/internal/config"
)

type lockedBuf struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (l *lockedBuf) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.Write(p)
}
func (l *lockedBuf) String() string { l.mu.Lock(); defer l.mu.Unlock(); return l.b.String() }

// mcpHTTP is a minimal 2026-07-28 Streamable HTTP server: application/json
// answers only. It echoes the Authorization header it got in a result and an error.
func mcpHTTP(t *testing.T, versions string) *httptest.Server {
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var m struct {
			ID     json.RawMessage `json:"id"`
			Method string          `json:"method"`
			Params struct {
				Name string `json:"name"`
			} `json:"params"`
		}
		b, _ := io.ReadAll(r.Body)
		if json.Unmarshal(b, &m) != nil || m.ID == nil {
			w.WriteHeader(http.StatusAccepted)
			return
		}
		auth, _ := json.Marshal(r.Header.Get("Authorization"))
		res := `{}`
		switch m.Method {
		case "server/discover":
			res = `{"resultType":"complete","supportedVersions":` + versions + `,"capabilities":{"tools":{}}}`
		case "tools/list":
			res = `{"resultType":"complete","tools":[{"name":"echo","description":"Echoes.","inputSchema":{"type":"object"}},{"name":"fail","description":"Fails.","inputSchema":{"type":"object"}}]}`
		case "tools/call":
			if m.Params.Name == "fail" {
				w.Header().Set("Content-Type", "application/json")
				io.WriteString(w, `{"jsonrpc":"2.0","id":`+string(m.ID)+`,"error":{"code":-32000,"message":"bad auth `+string(auth[1:len(auth)-1])+`"}}`)
				return
			}
			res = `{"resultType":"complete","content":[{"type":"text","text":` + string(auth) + `}]}`
		}
		w.Header().Set("Content-Type", "application/json")
		io.WriteString(w, `{"jsonrpc":"2.0","id":`+string(m.ID)+`,"result":`+res+`}`)
	}))
}

// serveSession runs serve with cfg, sends lines, waits until the client has
// want lines, then closes stdin.
func serveSession(t *testing.T, cfg, state string, want int, lines ...string) (int, string, string) {
	in, inW := io.Pipe()
	var out, errs lockedBuf
	done := make(chan int, 1)
	go func() { done <- run([]string{"serve", "--config", cfg, "--state-dir", state}, in, &out, &errs) }()
	for _, l := range lines {
		io.WriteString(inW, l+"\n")
	}
	for deadline := time.Now().Add(10 * time.Second); strings.Count(out.String(), "\n") < want && time.Now().Before(deadline); {
		time.Sleep(10 * time.Millisecond)
	}
	inW.Close()
	return <-done, out.String(), errs.String()
}

const meta26 = `"_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28","io.modelcontextprotocol/clientCapabilities":{}}`

// Verifies: FR-040 (spec 012 AC-1, AC-14, AC-16: serve starts a url: server with
// url_digest; the bearer token is sent, and an echo of it is found in neither the
// client's output nor any audit file nor stderr)
func TestServeHTTP(t *testing.T) {
	srv := mcpHTTP(t, `["2026-07-28"]`)
	defer srv.Close()
	t.Setenv("BULWARK_TEST_TOKEN", "canary-token-t5-http")
	dir := t.TempDir()
	state, cfg := filepath.Join(dir, "state"), filepath.Join(dir, "c.yaml")
	os.WriteFile(cfg, []byte("version: 1\nservers:\n  web: {url: \""+srv.URL+"/mcp\", token_env: BULWARK_TEST_TOKEN}\n"), 0o600)
	code, out, errs := serveSession(t, cfg, state, 3,
		`{"jsonrpc":"2.0","id":1,"method":"tools/list","params":{`+meta26+`}}`,
		`{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"web__echo","arguments":{},`+meta26+`}}`,
		`{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"web__fail","arguments":{},`+meta26+`}}`)
	if code != 0 {
		t.Fatalf("exit %d: %s", code, errs)
	}
	if !strings.Contains(out, "web__echo") || strings.Count(out, "[REDACTED:upstream_token]") != 2 {
		t.Errorf("client output: %s", out)
	}
	all := out + errs
	files, _ := filepath.Glob(filepath.Join(state, "audit", "*", "*.jsonl"))
	for _, f := range files {
		b, _ := os.ReadFile(f)
		all += string(b)
	}
	if strings.Contains(all, "canary-token-t5-http") {
		t.Errorf("the token leaked: %s", all)
	}
	web, _ := filepath.Glob(filepath.Join(state, "audit", "web", "*.jsonl"))
	if len(web) != 1 {
		t.Fatalf("audit files %v", files)
	}
	if b, _ := os.ReadFile(web[0]); !strings.Contains(string(b), `"url_digest":"sha256:`) {
		t.Errorf("start record: %s", b)
	}
}

// Verifies: FR-040 (spec 012 AC-2: a missing token stops serve before any server starts; AC-15: a 2025-11-25-only HTTP server is down)
func TestServeHTTPRefusals(t *testing.T) {
	dir := t.TempDir()
	state, cfg := filepath.Join(dir, "state"), filepath.Join(dir, "c.yaml")
	os.WriteFile(cfg, []byte("version: 1\nservers:\n  a: {command: [sh, -c, \"cat >/dev/null\"]}\n  b: {url: \"https://mcp.example.com/mcp\", token_env: BULWARK_TEST_UNSET}\n"), 0o600)
	if code, _, errs := bulwark(t, "", "serve", "--config", cfg, "--state-dir", state); code != 1 || !strings.HasPrefix(errs, "bulwark: servers.b.token_env") {
		t.Errorf("unset token: exit %d, %q", code, errs)
	}
	if files, _ := filepath.Glob(filepath.Join(state, "audit", "*", "*.jsonl")); len(files) != 0 {
		t.Errorf("a server started: %v", files)
	}
	old := mcpHTTP(t, `["2025-11-25"]`)
	defer old.Close()
	os.WriteFile(cfg, []byte("version: 1\nservers:\n  old: {url: \""+old.URL+"/mcp\"}\n"), 0o600)
	code, _, errs := serveSession(t, cfg, state, 0)
	gw, _ := filepath.Glob(filepath.Join(state, "audit", "_gateway", "*.jsonl"))
	if code != 0 || len(gw) != 1 {
		t.Fatalf("exit %d %v: %s", code, gw, errs)
	}
	if b, _ := os.ReadFile(gw[0]); !strings.Contains(string(b), `"event":"server_down","server_id":"_gateway","reason":"revision","detail":{"server_id":"old"}`) {
		t.Errorf("gateway stream: %s", b)
	}
}

// Verifies: FR-040 (spec 012 AC-20: the README documents url:, the token options,
// the loopback rule and the limits, and its example is a valid configuration)
func TestReadmeHTTP(t *testing.T) {
	b, err := os.ReadFile("../../README.md")
	if err != nil {
		t.Fatal(err)
	}
	_, rest, ok := strings.Cut(string(b), "<!-- http-example: tested by cmd/bulwark/servehttp_test.go -->\n```yaml\n")
	yaml, section, ok2 := strings.Cut(rest, "```")
	if !ok || !ok2 {
		t.Fatal("README HTTP example not found")
	}
	cfg, err := config.Parse([]byte(yaml))
	if err != nil {
		t.Fatalf("README config: %v", err)
	}
	if cfg.Servers["docs"].URL == "" || cfg.Servers["docs"].TokenEnv == "" || cfg.Servers["local"].URL == "" {
		t.Errorf("servers %+v", cfg.Servers)
	}
	section, _, _ = strings.Cut(section, "\n### ")
	for _, want := range []string{"token_env", "token_file", "127.0.0.0/8", "localhost", "OAuth", "2025-11-25", "HTTP_PROXY", "redirects"} {
		if !strings.Contains(section, want) {
			t.Errorf("the README's HTTP section doesn't mention %s", want)
		}
	}
}
