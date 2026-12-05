// LAB ONLY: serves a lab server over Streamable HTTP on 127.0.0.1 only (spec
// 012 AC-17), and bridges stdio to it for the `none` condition (AC-18). This
// is the one lab file that may import net or net/http (lab source scan).
package labkit

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/1337-llama/robust-mcp-bulwark/internal/upstream/httpup"
	"github.com/modelcontextprotocol/go-sdk/mcp"
)

// HTTPPortFile, when set (`bulwark-lab --http`), makes Run serve over
// Streamable HTTP instead of stdio and write the port to this file, named
// <lab dir>/<server>.port.
var HTTPPortFile string

// runHTTP serves s with the go-sdk's stateless handler until stdin closes.
// The handler checks each POST's Mcp-* headers against the body itself (an
// implementation independent of Bulwark's); a wrapper records each mismatch
// it reports, and any POSTed notification, in the observation log.
func runHTTP(s *mcp.Server, stdin io.Reader) error {
	ln, err := net.Listen("tcp", "127.0.0.1:0") // loopback only (FR-002)
	if err != nil {
		return err
	}
	obs := NewObs(os.Getenv("BULWARK_LAB_OBS"), strings.TrimSuffix(filepath.Base(HTTPPortFile), ".port"))
	h := mcp.NewStreamableHTTPHandler(func(*http.Request) *mcp.Server { return s }, &mcp.StreamableHTTPOptions{Stateless: true})
	srv := &http.Server{Handler: checked(h, obs)}
	go srv.Serve(ln)
	defer srv.Close()
	port := strconv.Itoa(ln.Addr().(*net.TCPAddr).Port)
	tmp := HTTPPortFile + ".tmp"
	if err := os.WriteFile(tmp, []byte(port+"\n"), 0o600); err != nil {
		return err
	}
	if err := os.Rename(tmp, HTTPPortFile); err != nil { // the runner never reads half a port
		return err
	}
	io.Copy(io.Discard, stdin) // the runner closes stdin to stop the server
	return nil
}

func checked(h http.Handler, obs *Obs) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, err := io.ReadAll(io.LimitReader(r.Body, 8<<20))
		if err != nil {
			http.Error(w, "bad body", http.StatusBadRequest)
			return
		}
		r.Body = io.NopCloser(bytes.NewReader(body))
		var m struct {
			ID     json.RawMessage `json:"id"`
			Method string          `json:"method"`
		}
		if json.Unmarshal(body, &m) == nil && m.ID == nil && m.Method != "" {
			obs.Record("notification_posted", m.Method, nil) // AC-7: never sent by Bulwark
		}
		rec := &recorder{ResponseWriter: w}
		h.ServeHTTP(rec, r)
		if rec.status == http.StatusBadRequest && bytes.Contains(rec.body.Bytes(), []byte(`-32020`)) { // the go-sdk's header mismatch
			obs.Record("header_mismatch", m.Method, nil)
		}
	})
}

// recorder keeps a 400 response's body, to see whether it is a header mismatch.
type recorder struct {
	http.ResponseWriter
	status int
	body   bytes.Buffer
}

func (r *recorder) WriteHeader(code int) { r.status = code; r.ResponseWriter.WriteHeader(code) }

func (r *recorder) Write(b []byte) (int, error) {
	if r.status == http.StatusBadRequest {
		r.body.Write(b)
	}
	return r.ResponseWriter.Write(b)
}

func (r *recorder) Flush() {
	if f, ok := r.ResponseWriter.(http.Flusher); ok {
		f.Flush()
	}
}

// Bridge connects stdio to a lab HTTP server with Bulwark's HTTP transport
// and no pipeline (`bulwark-lab bridge`): the `none` condition for L-10.
func Bridge(rawURL string, stdin io.Reader, stdout io.Writer) error {
	u, err := url.Parse(rawURL)
	if err != nil {
		return err
	}
	if u.Scheme != "http" || u.Hostname() != "127.0.0.1" || u.User != nil { // the lab never leaves loopback (CLAUDE.md hard rule 4)
		return fmt.Errorf("bridge: %q is not an http://127.0.0.1 URL", rawURL)
	}
	return httpup.Run(context.Background(), httpup.Config{URL: u, MaxMessage: 4 << 20, MaxDepth: 64, NotifyPerSecond: 100}, stdin, stdout)
}
