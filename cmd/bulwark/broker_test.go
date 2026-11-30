package main

import (
	"context"
	"testing"

	"github.com/1337-llama/robust-mcp-bulwark/internal/config"
	"github.com/1337-llama/robust-mcp-bulwark/internal/pipeline"
	"github.com/1337-llama/robust-mcp-bulwark/internal/taint"
)

// Verifies: FR-043 (spec 011 AC-7, AC-8, AC-3: one broker per process, shared by every server; BrokerRetry before MRTR, BrokerPrompt after Taint; off means no broker)
func TestBrokerWiring(t *testing.T) {
	cfg, err := config.Parse([]byte("version: 1\nservers: {a: {command: [x]}, b: {command: [y]}}\n"))
	if err != nil {
		t.Fatal(err)
	}
	state := t.TempDir()
	bk, tset := newBroker(cfg), &taint.Set{}
	if bk == nil {
		t.Fatal("the broker is on by default")
	}
	index := func(c pipeline.Chain, name string) int {
		for i, ic := range c {
			if ic.Name() == name {
				return i
			}
		}
		return -1
	}
	for _, id := range []string{"a", "b"} {
		srv, err := newServer(context.Background(), cfg, id, "enforce", state, []string{"x"}, "sha256:d", "sha256:c", nil, tset, bk)
		if err != nil {
			t.Fatal(err)
		}
		defer srv.Close()
		c := srv.Options.Chain
		r, m, tx, p := index(c, "broker_retry"), index(c, "mrtr"), index(c, "taint"), index(c, "broker_prompt")
		if r < 0 || m < 0 || r > m || p != len(c)-1 || tx != p-1 {
			t.Errorf("%s: broker_retry %d, mrtr %d, taint %d, broker_prompt %d of %d", id, r, m, tx, p, len(c))
		}
		if c[r].(*pipeline.BrokerRetry).Broker != bk || c[p].(*pipeline.BrokerPrompt).Broker != bk || c[index(c, "policy")].(*pipeline.Policy).Broker != bk {
			t.Errorf("%s: not the process's broker", id)
		}
	}
	off, _ := config.Parse([]byte("version: 1\nbroker: {enabled: false}\n"))
	if newBroker(off) != nil {
		t.Error("broker.enabled: false still made a broker")
	}
}
