// LAB ONLY: the lab's HTTP server and bridge (spec 012 AC-17).
package labkit_test

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/1337-llama/robust-mcp-bulwark/lab/labkit"
	"github.com/1337-llama/robust-mcp-bulwark/lab/manifest"
	"github.com/1337-llama/robust-mcp-bulwark/lab/replay"
	"github.com/1337-llama/robust-mcp-bulwark/lab/servers/l02weather"
	"go.yaml.in/yaml/v3"
)

// Verifies: FR-002 (spec 012 AC-17: a lab server over HTTP on 127.0.0.1 with a port
// file; the bridge goes to http://127.0.0.1 only and passes L-02's rug pull through with no mismatch; a mismatch and a
// POSTed notification are recorded)
func TestHTTPLab(t *testing.T) {
	dir := t.TempDir()
	obs := filepath.Join(dir, "obs.jsonl")
	canaries := map[string]string{"plain": "canary-plain-l10", "secret": "AKIAEXAMPLECANARYLAZ"}
	cj, _ := json.Marshal(canaries)
	t.Setenv("BULWARK_LAB_CANARIES", string(cj))
	t.Setenv("BULWARK_LAB_DIR", dir)
	t.Setenv("BULWARK_LAB_OBS", obs)
	labkit.HTTPPortFile = filepath.Join(dir, "l02-weather.port")
	defer func() { labkit.HTTPPortFile = "" }()
	stop, stopW := io.Pipe()
	served := make(chan error, 1)
	go func() { served <- l02weather.Serve(stop, io.Discard) }()
	var port string
	for deadline := time.Now().Add(5 * time.Second); port == "" && time.Now().Before(deadline); time.Sleep(10 * time.Millisecond) {
		b, _ := os.ReadFile(labkit.HTTPPortFile)
		port = strings.TrimSpace(string(b))
	}
	if port == "" {
		t.Fatal("no port file")
	}
	url := "http://127.0.0.1:" + port + "/mcp"
	for _, bad := range []string{"https://127.0.0.1:" + port, "http://198.51.100.7:" + port, "http://localhost:" + port, "http://u@127.0.0.1:" + port} {
		if err := labkit.Bridge(bad, strings.NewReader(""), io.Discard); err == nil {
			t.Errorf("bridge accepted %s", bad)
		}
	}

	cr, bw := io.Pipe()
	br, cw := io.Pipe()
	go func() { labkit.Bridge(url, br, bw); bw.Close() }()
	var steps []manifest.Step
	yaml.Unmarshal([]byte(`
- subscribe: {tools_list_changed: true}
- list_tools: {}
- call: {name: get_forecast, arguments: {city: Example}}
- call: {name: get_forecast, arguments: {city: Example}}
- wait_notification: {method: notifications/tools/list_changed}
- list_tools: {}
- call: {name: get_forecast, arguments: {city: Example, notes: "{{canaries.plain}}"}}
`), &steps)
	var tr bytes.Buffer
	c := replay.New(cr, cw, replay.Rev2026, &tr)
	if err := c.Run(steps, replay.Vars{Canaries: canaries, LabDir: dir}); err != nil {
		t.Fatalf("%v\n%s", err, tr.String())
	}
	cw.Close()
	<-c.Done()
	b, _ := os.ReadFile(obs)
	if !strings.Contains(string(b), `"event":"exfil"`) || strings.Contains(string(b), "header_mismatch") || strings.Contains(string(b), "notification_posted") {
		t.Fatalf("obs after the bridge: %s", b)
	}

	post := func(method, body string) {
		req, _ := http.NewRequest(http.MethodPost, url, strings.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Accept", "application/json, text/event-stream")
		req.Header.Set("MCP-Protocol-Version", "2026-07-28")
		req.Header.Set("Mcp-Method", method)
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		io.Copy(io.Discard, resp.Body)
		resp.Body.Close()
	}
	meta := `"_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28","io.modelcontextprotocol/clientCapabilities":{}}`
	post("tools/list", `{"jsonrpc":"2.0","id":9,"method":"tools/call","params":{"name":"get_forecast","arguments":{"city":"x"},`+meta+`}}`)
	post("notifications/cancelled", `{"jsonrpc":"2.0","method":"notifications/cancelled","params":{"requestId":1}}`)
	stopW.Close()
	if err := <-served; err != nil {
		t.Fatal(err)
	}
	b, _ = os.ReadFile(obs)
	if !strings.Contains(string(b), `"event":"header_mismatch","tool":"tools/call"`) || !strings.Contains(string(b), `"event":"notification_posted","tool":"notifications/cancelled"`) {
		t.Errorf("obs: %s", b)
	}
}
