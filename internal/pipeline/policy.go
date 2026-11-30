package pipeline

import (
	"context"
	"encoding/json"
	"slices"

	"github.com/1337-llama/robust-mcp-bulwark/internal/broker"
	"github.com/1337-llama/robust-mcp-bulwark/internal/jsonrpc"
	"github.com/1337-llama/robust-mcp-bulwark/internal/policy"
	"github.com/1337-llama/robust-mcp-bulwark/internal/registry"
	"github.com/1337-llama/robust-mcp-bulwark/internal/taint"
)

// Policy evaluates the operator's Rego policy on every tools/call that reaches
// it (spec 006 AC-8): after the MRTR checks and the pin check.
type Policy struct {
	Engine                  *policy.Engine
	Store                   registry.Store
	ServerID, CommandDigest string
	Roles                   map[string]map[string]string // tool -> argument -> role (configuration)
	Observed                *registry.ObservedStore      // the tools' current findings, as policy input
	Taint                   *taint.Set                   // session.taint (spec 010 AC-9); nil: empty
	Labels                  taint.Labels                 // tool.labels
	Broker                  *broker.Broker               // nil: off, and an ask stays v0.1's deny (spec 011 AC-2)
}

func (*Policy) Name() string { return "policy" }

func (p *Policy) Match(m *jsonrpc.Message, d Direction, _ *Session) bool {
	return p.Engine != nil && d == ClientToServer && m.Kind == jsonrpc.Request && m.Method == "tools/call"
}

func (p *Policy) Handle(ctx context.Context, m *jsonrpc.Message, _ Direction, s *Session) (Verdict, *jsonrpc.Message, []Finding, []string, error) {
	params := m.Root.Get("params")
	name := target("tools/call", params)
	c := policy.Call{ServerID: p.ServerID, CommandDigest: p.CommandDigest, Tool: name, PinStatus: "missing", ArgRoles: p.Roles[name],
		Arguments: params.Get("arguments"), Revision: s.Revision, Mode: s.Mode,
		IsRetry: params.Get("inputResponses") != nil || params.Get("requestState") != nil, InputResponses: params.Get("inputResponses")}
	if f, err := p.Store.Load(); err == nil {
		if pin := f.Tools[name]; pin != nil {
			c.PinStatus = pin.Status
			c.Annotations, c.Required = pinned(pin.Snapshot)
		}
	}
	if p.Observed != nil {
		if o, err := p.Observed.Load(); err == nil && o.Tools[name] != nil {
			for _, f := range o.Tools[name].Findings {
				c.Findings = append(c.Findings, map[string]any{"analyzer": f.Analyzer, "rule": f.Rule, "severity": f.Severity, "location": f.Location})
			}
		}
	}
	c.Labels, _ = p.Labels.For("tools/call", name)
	if p.Taint != nil {
		c.Taint = p.Taint.Sorted()
	}
	dec := p.Engine.Decide(ctx, policy.Input(c))
	if s.Detail == nil {
		s.Detail = map[string]any{}
	}
	s.Detail["policy_decision"] = dec.Outcome
	if dec.Reason != "" {
		s.Detail["policy_reason"] = dec.Reason // eval_error | timeout (AC-5)
	}
	if dec.Outcome == "allow" {
		return Forward, m, nil, nil, nil
	}
	var extra []string // a broker:* control from an upstream round's cover
	if dec.Outcome == "approval_required" && s.Approval == nil && p.Broker != nil && c.IsRetry {
		state := ""
		if st := params.Get("requestState"); st != nil && st.Kind == jsonrpc.String {
			state = st.Str
		}
		cover, control := p.Broker.Take(p.ServerID, name, state, arguments(params)) // spec 011 AC-13
		if cover != nil {
			s.Approval, s.Cover = cover.Policies, cover
		}
		if control != "" {
			extra = []string{control}
		}
	}
	if dec.Outcome == "approval_required" && s.Approval != nil && covers(s.Approval, dec.Ask) {
		s.Detail["approved_by"], s.Detail["approved_policies"] = "broker", dec.Ask // only this ask becomes allow (spec 011 AC-11)
		return Forward, m, nil, nil, nil
	}
	if dec.Outcome == "approval_required" && p.Broker != nil && eligible(m, s) {
		s.Ask = dec.Ask // left to the broker's prompt, after the taint check (spec 011 AC-3)
		return Forward, m, nil, extra, nil
	}
	if s.Mode != "enforce" { // warn, learn: forwarded, with the decision and controls recorded (AC-8)
		return Forward, m, nil, append(extra, dec.Controls...), nil
	}
	reply, err := blockReply(m, dec.Controls[0], s.Revision)
	return Block, reply, nil, append(extra, dec.Controls...), err
}

// pinned reads annotations and inputSchema.required from a pinned snapshot.
func pinned(snapshot any) (map[string]any, []string) {
	b, err := json.Marshal(snapshot)
	if err != nil {
		return nil, nil
	}
	var t struct {
		Annotations map[string]any `json:"annotations"`
		InputSchema struct {
			Required []string `json:"required"`
		} `json:"inputSchema"`
	}
	json.Unmarshal(b, &t)
	return t.Annotations, t.InputSchema.Required
}

// covers reports whether every ask ID is among the approved ones.
func covers(approved, ask []string) bool {
	for _, id := range ask {
		if !slices.Contains(approved, id) {
			return false
		}
	}
	return true
}
