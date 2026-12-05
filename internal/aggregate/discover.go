package aggregate

import (
	"context"
	"encoding/json"
	"math"
	"strconv"
	"strings"
	"sync"

	"github.com/1337-llama/robust-mcp-bulwark/internal/audit"
	"github.com/1337-llama/robust-mcp-bulwark/internal/jsonrpc"
)

// Revision is the only revision serve speaks (decision 57).
const Revision = "2026-07-28"

const ownMeta = `{"_meta":{"io.modelcontextprotocol/protocolVersion":"` + Revision + `","io.modelcontextprotocol/clientCapabilities":{}}}`

// revisionOK answers a request that isn't 2026-07-28 with -32022 (AC-4).
func (r *router) revisionOK(m *jsonrpc.Message) bool {
	requested := jsonrpc.RequestedVersion(m)
	if m.Method != "initialize" && requested == Revision {
		return true
	}
	r.audit(audit.Record{Event: "revision_refused", Direction: "c2s", Method: m.Method, JSONRPCID: jsonrpc.Serialize(m.ID), Reason: "requested " + strconv.Quote(requested)})
	r.toClient(jsonrpc.UnsupportedVersion(m.ID, []string{Revision}, requested))
	return false
}

// probe sends Bulwark's own server/discover; a server that fails it is down
// (AC-4: reason revision for -32022 or Method not found; AC-16), and so is
// one whose result doesn't offer Revision (spec 012 AC-15).
func (r *router) probe(ctx context.Context, c *conn) {
	m, err := c.call(ctx, r.o.Timeout, "server/discover", ownMeta)
	reason := ""
	switch {
	case err != nil:
		reason = err.Error()
	case m.Root.Get("error") != nil:
		reason = "error"
		if code := m.Root.Get("error").Get("code"); code != nil && (code.Num == "-32022" || code.Num == "-32601") {
			reason = "revision"
		}
	case !offers(m.Root.Get("result").Get("supportedVersions")): // a 2025-11-25-only server (spec 012 AC-15)
		reason = "revision"
	}
	c.mu.Lock()
	c.alive = reason == ""
	if reason == "" {
		c.caps = m.Root.Get("result").Get("capabilities")
	}
	c.mu.Unlock()
	if reason != "" {
		r.audit(audit.Record{Event: "server_down", Reason: reason, Detail: map[string]any{"server_id": c.id}})
	}
}

// offers reports whether a supportedVersions array lists Revision.
func offers(v *jsonrpc.Value) bool {
	if v == nil || v.Kind != jsonrpc.Array {
		return false
	}
	for _, e := range v.Elems {
		if e.Kind == jsonrpc.String && e.Str == Revision {
			return true
		}
	}
	return false
}

// live returns the servers that are up, in configuration order.
func (r *router) live() []*conn {
	var l []*conn
	for _, c := range r.upstream {
		if c.isAlive() {
			l = append(l, c)
		}
	}
	return l
}

// fanOut sends Bulwark's own request to every live server at once and returns
// the results in configuration order (nil for a server that failed).
func (r *router) fanOut(method, params string) ([]*conn, []*jsonrpc.Value) {
	cs := r.live()
	res := make([]*jsonrpc.Value, len(cs))
	var wg sync.WaitGroup
	for i, c := range cs {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if m, err := c.call(context.Background(), r.o.Timeout, method, params); err == nil {
				res[i] = m.Root.Get("result")
			}
		}()
	}
	wg.Wait()
	return cs, res
}

// cacheFields merges ttlMs (the smallest, after spec 003 AC-16 normalization:
// no valid hint counts as 0) and cacheScope (private unless every result says
// public) for a merged result (AC-5, AC-9).
func cacheFields(results []*jsonrpc.Value) (int64, string) {
	ttl, scope, first := int64(0), "private", true
	for _, v := range results {
		if v != nil {
			scope = "public" // with no result at all, nothing says the answer is public
		}
	}
	for _, v := range results {
		if v == nil {
			continue
		}
		t := normalizeTTL(v.Get("ttlMs"))
		if first || t < ttl {
			ttl, first = t, false
		}
		if s := v.Get("cacheScope"); s == nil || s.Kind != jsonrpc.String || s.Str != "public" {
			scope = "private"
		}
	}
	return ttl, scope
}

func normalizeTTL(v *jsonrpc.Value) int64 {
	if v == nil || v.Kind != jsonrpc.Number {
		return 0
	}
	f, err := strconv.ParseFloat(v.Num, 64)
	if err != nil || math.IsInf(f, 0) || f != math.Trunc(f) || f <= 0 || f > 1<<31 {
		return 0
	}
	return int64(f)
}

// discover answers the client's server/discover itself (AC-5).
func (r *router) discover(m *jsonrpc.Message) {
	cs, results := r.fanOut("server/discover", ownMeta)
	caps := map[string]map[string]bool{}
	var instructions []string
	for i, v := range results {
		if v == nil {
			continue
		}
		c := v.Get("capabilities")
		for _, name := range []string{"tools", "prompts", "resources", "completions"} { // others: nothing routes them
			cv := c.Get(name)
			if cv == nil || cv.Kind != jsonrpc.Object {
				continue
			}
			if caps[name] == nil {
				caps[name] = map[string]bool{}
			}
			for _, flag := range []string{"listChanged", "subscribe"} {
				if f := cv.Get(flag); f != nil && f.Kind == jsonrpc.Bool && f.Bool && name != "completions" && (flag == "listChanged" || name == "resources") {
					caps[name][flag] = true
				}
			}
		}
		if s := v.Get("instructions"); s != nil && s.Kind == jsonrpc.String && strings.TrimSpace(s.Str) != "" {
			instructions = append(instructions, "["+cs[i].id+"]\n"+s.Str)
		}
	}
	ttl, scope := cacheFields(results)
	res := map[string]any{
		"resultType": "complete", "supportedVersions": []string{Revision}, "capabilities": caps, "ttlMs": ttl, "cacheScope": scope,
		"_meta": map[string]any{"io.modelcontextprotocol/serverInfo": map[string]string{"name": "bulwark", "version": r.o.Version}},
	}
	if len(instructions) > 0 {
		res["instructions"] = strings.Join(instructions, "\n\n")
	}
	r.result(m.ID, res)
}

func (r *router) result(id *jsonrpc.Value, res any) {
	b, err := json.Marshal(res)
	if err != nil {
		r.toClient(jsonrpc.ErrorResponse(id, jsonrpc.CodeInternal, "Internal error", nil))
		return
	}
	r.toClient([]byte(`{"jsonrpc":"2.0","id":` + string(jsonrpc.Serialize(id)) + `,"result":` + string(b) + `}`))
}
