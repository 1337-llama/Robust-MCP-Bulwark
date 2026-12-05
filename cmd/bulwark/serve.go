package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"flag"
	"fmt"
	"io"
	"net/url"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/1337-llama/robust-mcp-bulwark/internal/aggregate"
	"github.com/1337-llama/robust-mcp-bulwark/internal/audit"
	"github.com/1337-llama/robust-mcp-bulwark/internal/config"
	"github.com/1337-llama/robust-mcp-bulwark/internal/proxy"
	"github.com/1337-llama/robust-mcp-bulwark/internal/state"
	"github.com/1337-llama/robust-mcp-bulwark/internal/taint"
	"github.com/1337-llama/robust-mcp-bulwark/internal/upstream/httpup"
)

// serveID is FR-041's rule: the first "__" in a tool name ends the server ID,
// and IDs starting with "_" are Bulwark's own streams (such as _gateway).
func serveID(id string) bool {
	return state.ValidServerID(id) && !strings.Contains(id, "__") && !strings.HasPrefix(id, "_") && !strings.HasSuffix(id, "_")
}

type syncWriter struct {
	mu sync.Mutex
	w  io.Writer
}

func (s *syncWriter) Write(b []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.w.Write(b)
}

// prefixed starts each line with "[id] ", so the servers' stderr lines can
// be told apart on the shared stream.
type prefixed struct {
	mu  sync.Mutex
	w   io.Writer
	p   []byte
	mid bool // the last write ended inside a line
}

func (p *prefixed) Write(b []byte) (int, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	var out []byte
	for _, line := range bytes.SplitAfter(b, []byte("\n")) {
		if len(line) == 0 {
			continue
		}
		if !p.mid {
			out = append(out, p.p...)
		}
		out = append(out, line...)
		p.mid = line[len(line)-1] != '\n'
	}
	_, err := p.w.Write(out)
	return len(b), err
}

// serve runs one gateway for every configured server with a command or a url
// (spec 009, spec 012).
func serve(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("serve", flag.ContinueOnError)
	fs.SetOutput(stderr)
	cfgPath := fs.String("config", defaultConfig(), "configuration file")
	stateDir := fs.String("state-dir", defaultStateDir(), "state directory")
	if fs.Parse(args) != nil || fs.NArg() != 0 {
		return 2
	}
	stderr = &syncWriter{w: stderr} // every server's stderr and Bulwark's own share it
	fail := func(f string, a ...any) int { fmt.Fprintf(stderr, "bulwark: "+f+"\n", a...); return 1 }
	cfg, err := config.Load(*cfgPath) // serve has no --mode to fall back on: any error stops it
	if err != nil {
		return fail("%v", err)
	}
	var ids []string
	prepMode := "warn"
	for _, id := range cfg.Order() {
		s := cfg.Servers[id]
		if s.Command == nil && s.URL == "" {
			continue // settings for wrap only
		}
		if !serveID(id) {
			return fail("servers.%s: a serve server ID must match %s, must not contain __, start or end with _, be . or .., or end in .observed", id, state.ValidID)
		}
		if s.Mode == "enforce" {
			prepMode = "enforce"
		}
		ids = append(ids, id)
	}
	if len(ids) == 0 {
		return fail("%s: no server has command: or url: (nothing to serve)", *cfgPath)
	}
	tokens := map[string]string{}
	for _, id := range ids { // every token before any server starts (spec 012 AC-2)
		if cfg.Servers[id].URL == "" {
			continue
		}
		tok, err := loadToken(id, cfg.Servers[id], os.Getenv)
		if err != nil {
			return fail("%v", err)
		}
		tokens[id] = tok
	}
	warnings, err := state.Prepare(*stateDir, prepMode)
	for _, w := range warnings {
		fmt.Fprintln(stderr, "bulwark: warning:", w)
	}
	if err != nil {
		return fail("%v", err)
	}
	cfgDigest := "none"
	if b, err := os.ReadFile(*cfgPath); err == nil {
		sum := sha256.Sum256(b)
		cfgDigest = "sha256:" + hex.EncodeToString(sum[:])
	}
	ctx, cancel := context.WithCancel(context.Background())
	sigs := make(chan os.Signal, 1)
	signal.Notify(sigs, os.Interrupt, syscall.SIGTERM)
	defer signal.Stop(sigs)
	go func() {
		select {
		case <-sigs:
			cancel()
		case <-ctx.Done():
		}
	}()
	var servers []*server
	defer func() {
		cancel() // stop every pins.Watch before its audit file closes
		for _, s := range servers {
			s.Close()
		}
	}()
	var ups []aggregate.Upstream
	tset, bk := &taint.Set{}, newBroker(cfg) // one taint set and one broker for every server (spec 010 AC-3, spec 011 AC-7)
	for _, id := range ids {
		s := cfg.Servers[id]
		mode := s.Mode
		if mode == "" {
			mode = "warn"
		}
		var digest string
		if s.URL != "" {
			digest, err = state.URLDigest(s.URL) // spec 012 AC-16
		} else {
			digest, err = state.CommandDigest(s.Command)
		}
		if err != nil {
			return fail("servers.%s: %v", id, err)
		}
		srv, err := newServer(ctx, cfg, id, mode, *stateDir, s.Command, digest, cfgDigest, stderr, tset, bk, tokens[id])
		if err != nil {
			return fail("servers.%s: %v", id, err)
		}
		servers = append(servers, srv)
		argv := s.Command
		var errs io.Writer = &prefixed{w: stderr, p: []byte("[" + id + "] ")}
		if s.URL != "" {
			errs = &masked{w: errs, secret: []byte(tokens[id])} // spec 012 AC-14
			srv.Options.Transport = httpTransport(cfg, id, tokens[id], srv.Audit)
		}
		ups = append(ups, aggregate.Upstream{ID: id, HTTP: s.URL != "", Run: func(ctx context.Context, in io.Reader, out io.Writer) (int, error) {
			code, err := proxy.Run(ctx, srv.Options, argv, in, out, errs)
			if err != nil {
				srv.Audit.Write(audit.Record{Event: "stop", ServerID: id, Reason: "internal_error"})
			}
			return code, err
		}})
	}
	gw, err := audit.Open(filepath.Join(*stateDir, "audit", aggregate.GatewayID), filepath.Join(*stateDir, "audit.key"), time.Now)
	if err != nil {
		return fail("%v", err)
	}
	defer gw.Close()
	code, err := aggregate.Run(ctx, aggregate.Options{Upstreams: ups, Audit: gw, MaxMessage: cfg.Limits.MaxMessageBytes, MaxDepth: cfg.Limits.MaxDepth,
		ConfigDigest: cfgDigest, Version: version, Timeout: cfg.Limits.GatewayRequestTimeout.Duration, RestartLimit: cfg.Limits.RestartLimit}, stdin, stdout)
	if err != nil {
		fmt.Fprintln(stderr, "bulwark:", err)
	}
	return code
}

// masked replaces a secret in each write with [REDACTED:upstream_token]
// (spec 012 AC-14). Bulwark writes whole lines, so a secret is never split.
type masked struct {
	w      io.Writer
	secret []byte
}

func (m *masked) Write(b []byte) (int, error) {
	if len(m.secret) == 0 {
		return m.w.Write(b)
	}
	if _, err := m.w.Write(bytes.ReplaceAll(b, m.secret, []byte("[REDACTED:upstream_token]"))); err != nil {
		return 0, err
	}
	return len(b), nil
}

// httpTransport runs a url: server through httpup in place of a child process
// (spec 012 plan).
func httpTransport(cfg *config.Config, id, token string, aw *audit.Writer) func(context.Context, io.Reader, io.Writer) error {
	s := cfg.Servers[id]
	u, _ := url.Parse(s.URL) // validated by config.Load (AC-1)
	c := httpup.Config{URL: u, Token: token,
		Connect: s.HTTPConnectTimeout.Duration, Header: s.HTTPResponseHeaderTimeout.Duration,
		Idle: s.HTTPIdleTimeout.Duration, Request: s.HTTPRequestTimeout.Duration,
		MaxMessage: cfg.Limits.MaxMessageBytes, MaxDepth: cfg.Limits.MaxDepth, NotifyPerSecond: cfg.Limits.NotificationsPerSecond,
		Audit: func(e string, d map[string]any) { aw.Write(audit.Record{Event: e, ServerID: id, Detail: d}) }}
	return func(ctx context.Context, in io.Reader, out io.Writer) error { return httpup.Run(ctx, c, in, out) }
}
