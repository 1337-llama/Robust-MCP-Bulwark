package main

import (
	"context"
	"fmt"
	"io"
	"path/filepath"
	"time"

	"github.com/1337-llama/robust-mcp-bulwark/internal/analyzers"
	"github.com/1337-llama/robust-mcp-bulwark/internal/audit"
	"github.com/1337-llama/robust-mcp-bulwark/internal/config"
	"github.com/1337-llama/robust-mcp-bulwark/internal/jsonrpc"
	"github.com/1337-llama/robust-mcp-bulwark/internal/mcprev"
	"github.com/1337-llama/robust-mcp-bulwark/internal/mrtr"
	"github.com/1337-llama/robust-mcp-bulwark/internal/pipeline"
	"github.com/1337-llama/robust-mcp-bulwark/internal/policy"
	"github.com/1337-llama/robust-mcp-bulwark/internal/proxy"
	"github.com/1337-llama/robust-mcp-bulwark/internal/registry"
	"github.com/1337-llama/robust-mcp-bulwark/internal/state"
	"github.com/1337-llama/robust-mcp-bulwark/internal/taint"
)

// server is one upstream's v0.1 gateway: its pipeline, audit stream and
// proxy options. wrap runs one; serve (spec 009) runs one per configured
// server, so each gets exactly what wrap gives it (spec 009 AC-2).
type server struct {
	Options proxy.Options
	Audit   *audit.Writer
}

func (s *server) Close() { s.Audit.Close() }

func newServer(ctx context.Context, cfg *config.Config, id, mode, stateDir string, argv []string, digest, cfgDigest string, stderr io.Writer, tset *taint.Set) (*server, error) {
	baseline := cfg.Policy.BaselineAllow == nil || *cfg.Policy.BaselineAllow
	engine, err := policy.Load(cfg.Policy.Dirs, baseline, cfg.Policy.EvalTimeout.Duration) // spec 006 AC-4: every mode
	if err != nil {
		return nil, fmt.Errorf("policy: %v", err)
	}
	aw, err := audit.Open(filepath.Join(stateDir, "audit", id), filepath.Join(stateDir, "audit.key"), time.Now)
	if err != nil {
		return nil, err
	}
	for _, w := range state.UnpinnedPackages(argv) { // spec 003 AC-5
		fmt.Fprintln(stderr, "bulwark: warning: identity.unpinned_package:", w)
		aw.Write(audit.Record{Event: "pin_event", ServerID: id, Reason: "identity.unpinned_package: " + w})
	}
	conn := &mcprev.Conn{}
	set, err := analyzers.New(*cfg.Analyzers.Enabled) // spec 004
	if err != nil {
		aw.Close()
		return nil, err
	}
	pins := &pipeline.Pins{ // spec 003
		Store: registry.Store{Path: filepath.Join(stateDir, "pins", id+".json")}, ServerID: id, CommandDigest: digest, Now: time.Now,
		Event:     func(d map[string]any) { aw.Write(audit.Record{Event: "pin_event", ServerID: id, Detail: d}) },
		Analyzers: set,
		Observed:  &registry.ObservedStore{Path: filepath.Join(stateDir, "pins", id+".observed.json")}, // spec 005 AC-1
		Command:   observedCommand(argv, digest),
		MaxAge:    300 * time.Second, MinAge: 30 * time.Second, Timeout: cfg.Limits.GatewayRequestTimeout.Duration,
	}
	if sc, ok := cfg.Servers[id]; ok {
		pins.MaxAge, pins.MinAge = sc.PinRecheckMaxAge.Duration, sc.PinRecheckMinAge.Duration
	}
	chain := pipeline.Chain{
		pipeline.Revision{Conn: conn},
		&pipeline.RateLimit{PerSecond: cfg.Limits.NotificationsPerSecond, Now: time.Now, OnListChanged: pins.MarkStale},
		&pipeline.MRTR{Table: &mrtr.Table{Now: time.Now}, Enforce: cfg.MRTR.Mode == "enforce", // spec 006: before the pin check
			Event: func(d map[string]any) { aw.Write(audit.Record{Event: "mrtr_input_required", ServerID: id, Detail: d}) }},
		pins,
		&pipeline.Secrets{Requests: cfg.Secrets.Requests, Results: cfg.Secrets.Results}, // spec 007: before the policy
		pipeline.Inspect{Analyzers: set},
		&pipeline.Policy{Engine: engine, Store: pins.Store, ServerID: id, CommandDigest: digest, Roles: cfg.Servers[id].ArgRoles, Observed: pins.Observed,
			Taint: tset, Labels: cfg.Servers[id].Labels},
		&pipeline.Taint{Set: tset, Labels: cfg.Servers[id].Labels, Max: cfg.Limits.MaxOutstandingRequests, // spec 010: last, after the policy (AC-7)
			Event: func(e string, rid *jsonrpc.Value, d map[string]any) {
				aw.Write(audit.Record{Event: e, ServerID: id, JSONRPCID: jsonrpc.Serialize(rid), Detail: d})
			},
			Warn: func(w string) { fmt.Fprintln(stderr, "bulwark: warning:", w) }},
	}
	return &server{Audit: aw, Options: proxy.Options{
		Mode: mode, ServerID: id, MaxMessage: cfg.Limits.MaxMessageBytes, MaxDepth: cfg.Limits.MaxDepth,
		MaxOutstanding: cfg.Limits.MaxOutstandingRequests, Chain: chain, Conn: conn, Audit: aw,
		Digest: digest, ConfigDigest: cfgDigest, Version: version,
		OnStart: func(g pipeline.Gateway) { pins.Attach(g); go pins.Watch(ctx, g, time.Second) }, // AC-14a: the 1 s event tier
	}}, nil
}
