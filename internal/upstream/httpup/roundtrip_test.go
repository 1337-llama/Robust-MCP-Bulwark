package httpup

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"sort"
	"testing"
	"time"
)

// Verifies: FR-040 (spec 012 AC-19: the p95 of a tools/call round trip through
// the HTTP transport to an in-process loopback server, logged next to spec 009's
// router figure; not gated, as NFR-004 excludes the upstream)
func TestHTTPRoundTrip(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		io.Copy(io.Discard, req.Body)
		w.Header().Set("Content-Type", "application/json")
		io.WriteString(w, `{"jsonrpc":"2.0","id":1,"result":{"resultType":"complete","content":[{"type":"text","text":"ok"}]}}`) // every request uses id 1
	}))
	defer srv.Close()
	u, _ := url.Parse(srv.URL)
	inR, inW := io.Pipe()
	outR, outW := io.Pipe()
	c := Config{URL: u, Connect: time.Second, Header: time.Second, Idle: time.Second, Request: 5 * time.Second, MaxMessage: 1 << 16, MaxDepth: 64, NotifyPerSecond: 100}
	go func() { Run(context.Background(), c, inR, outW); outW.Close() }()
	sc := bufio.NewScanner(outR)
	line := fmt.Sprintf(`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"echo","arguments":{"x":"y"},%s}}`+"\n", m26)
	var samples []time.Duration
	for i := 0; i < 600; i++ {
		start := time.Now()
		io.WriteString(inW, line)
		if !sc.Scan() {
			t.Fatal("no answer")
		}
		if i >= 100 { // after warm-up: connections are reused
			samples = append(samples, time.Since(start))
		}
	}
	inW.Close()
	sort.Slice(samples, func(i, j int) bool { return samples[i] < samples[j] })
	t.Logf("p95 tools/call round trip through the HTTP transport to a loopback server: %v over %d calls (not gated)", samples[len(samples)*95/100], len(samples))
}
