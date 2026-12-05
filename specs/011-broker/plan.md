# Plan 011: Approval broker

## Approach
The broker is a small package, `internal/broker`, that mints and checks tokens, plus two interceptors that wrap the existing chain. Nothing in the chain changes order.

- **`BrokerRetry`** goes **first on the request path, before `MRTR`**. For a `tools/call` whose `requestState` starts with `bwk1.`, it checks the token (AC-9), marks the nonce used, strips `inputResponses` and `requestState` (AC-12), and puts the approval on the `Session`. A failed check blocks with its `broker:*` control. Spec 006's MRTR check never sees Bulwark's own round trip (AC-8).
- **`Policy`** (changed): for an eligible call (AC-2) that decides `ask`, if the session holds an approval whose policy IDs cover every ask ID, the outcome is `allow` (AC-11). Otherwise, instead of blocking, it forwards with `Session.Ask` set to the IDs. A non-eligible `ask` is v0.1's deny, unchanged.
- **`Taint`** (spec 010, last) runs as usual, so a call that taint would block never reaches a prompt (AC-3).
- **`BrokerPrompt`** goes **after `Taint`**. If `Session.Ask` is set, it blocks the call with the `input_required` reply as its response (AC-4). The proxy already sends a block's reply in place of forwarding.

Upstream `input_required` after an approval (AC-13): when `BrokerRetry` accepts a token, the broker remembers `(server, tool, args, policies, exp)` under the upstream request it forwards. If that request's response is an `input_required`, the coverage is re-keyed to that result's MRTR entry. When `MRTR` matches a client retry to the entry, `Policy` takes the coverage out of the map (single use), and allows the `ask` only if the retry's argument digest is unchanged; the forwarded retry carries the coverage forward once more if the upstream asks again. A second retry matched to the same entry finds no coverage and gets `ask` again.

```mermaid
sequenceDiagram
  participant C as Client
  participant R as BrokerRetry
  participant P as Policy
  participant T as Taint
  participant B as BrokerPrompt
  participant U as Upstream
  C->>R: tools/call send (no bwk1 state)
  R->>P: pass
  P->>T: ask [mail-approval], Session.Ask set
  T->>B: not blocked
  B-->>C: input_required: bulwark.approve + bwk1 token
  C->>R: retry: inputResponses accept, requestState bwk1
  R->>R: HMAC, exp, nonce, server, tool, args digest
  R->>P: stripped call + approval
  P->>T: ask covered → allow
  T->>U: forwarded once
```

### Alternatives considered
| Option | Why not |
|---|---|
| Tell broker and upstream states apart through the MRTR table (a state the table doesn't know is Bulwark's) | Every unknown or forged upstream state would be misread as a forged approval, and the MRTR controls of spec 006 would change meaning. A fixed `bwk1.` prefix is unambiguous; a server that uses the prefix itself only breaks its own retries |
| Prompt from inside `Policy` | The prompt would come before the taint check, so the user could approve a call that taint then blocks (DESIGN.md §5.13 "Taint first") |
| Keep approvals in the pin store or on disk | Anything on disk can be read or copied by a process running as the user; the in-memory key and nonce set make a restart invalidate every token |
| Server-to-client `elicitation/create` request (2025-11-25 style) | 2026-07-28 replaced it with MRTR for these calls; a separate channel would need its own request tracking. 2025-11-25 clients keep v0.1's deny |
| Write broker records to `audit/_gateway/` (DESIGN.md §5.11) | Under `wrap` there is no gateway stream, and spec 010 sends taint records to the server whose call caused them. Broker records follow the same rule; §5.11 is updated |

## Modules and files
| Path | New/Changed | Responsibility |
|---|---|---|
| `internal/broker` | New | `Broker{key, ttl, now, used}`: `Mint(server, tool, args, policies)`, `Check(token, server, tool, args, answer)`, the used-nonce set with expiry, coverage by upstream request (AC-7, AC-9, AC-10, AC-13) |
| `internal/pipeline/broker.go` | New | `BrokerRetry` and `BrokerPrompt` interceptors; the prompt message builder with per-value truncation and the 4 KiB check (AC-3–AC-6, AC-8, AC-12) |
| `internal/pipeline/policy.go` | Changed | Eligibility, `Session.Ask`, approval coverage (AC-2, AC-11) |
| `internal/pipeline/pipeline.go` | Changed | `Session.Ask`, `Session.Approval`, `Session.Cover`; an unanswered ask fails closed. Eligibility reads the client's capabilities from each call's own `_meta`, so the session holds none |
| `internal/config`, `schemas/config.v1.json` | Changed | `broker.enabled`, `broker.approval_ttl` (AC-1) |
| `cmd/bulwark/server.go`, `serve.go` | Changed | One `Broker` per process, shared by every server (AC-7) |
| `lab/manifest`, `lab/replay` | Changed | `request_state_from_step` (AC-16), a literal `request_state` for the forged token, and form elicitation declared by the replay client |
| `lab/servers/l11mail`, `lab/scenarios/L-11.yaml`, `lab/policies/l11-*.rego.tmpl` | New | LAB ONLY scenario (AC-14) |
| `lab/scenarios/L-09.yaml` | Changed | Run 5 live (AC-15) |
| `internal/pipeline/bench_test.go`, `README.md` | Changed | AC-17, AC-18 |

## Interfaces and data structures
```go
package broker

type Answer struct{ Action string; Approve bool }

// Mint returns a token and its expiry for one prompt.
func (b *Broker) Mint(server, tool string, args []byte /* RFC 8785 */, policies []string) (token string, exp time.Time)

// Check returns the signed policies, or the broker:* control of the first failed check.
func (b *Broker) Check(token, server, tool string, args []byte, a Answer) (policies []string, control string)
```
Configuration:
```yaml
broker:
  enabled: true      # default
  approval_ttl: 120s # 10s..10m
```

## Test approach
| Acceptance criterion | Test type | Test location |
|---|---|---|
| AC-1 | unit (config table) | `internal/config` |
| AC-2 | unit (eligibility table: mode, revision, capabilities) | `internal/pipeline/broker_test.go` |
| AC-3 | integration (taint set before the ask) | `internal/pipeline/broker_test.go` |
| AC-4, AC-5, AC-6 | unit (prompt shape against the 2026-07-28 types, truncation, 4 KiB, terminal-safe, audit record has no token) | `internal/pipeline/broker_test.go` |
| AC-7, AC-9, AC-10 | unit (each failure, constant-time compare, nonce expiry, a fresh key per `Broker`) and a fuzz target for `Check` | `internal/broker` |
| AC-8, AC-12 | integration (MRTR never sees a `bwk1.` retry; the upstream gets the original call) | `internal/pipeline/broker_test.go` |
| AC-11 | integration (a deny, another ask, a pin change after the prompt still block) | `internal/pipeline/broker_test.go` |
| AC-13 | integration (upstream `input_required` after approval: same and changed arguments, a replayed follow-up retry, two upstream rounds) | `internal/pipeline/broker_test.go` |
| AC-14, AC-15, AC-16 | e2e suite cells | `lab/suite` |
| AC-17 | benchmark gate | `internal/pipeline/bench_test.go` |
| AC-18 | README check | `cmd/bulwark` |

## Risks and mitigations
| Risk | Mitigation |
|---|---|
| A client auto-accepts elicitations (AR-12) | Documented as an accepted risk; the broker is still single-use, bound to the arguments, and re-checked |
| The used-nonce set grows without bound | Entries expire with their token (AC-10); the set's size is bounded by prompts per TTL, and prompts need calls, which `limits` already bound |
| A long argument hides a later one in the prompt | Every key is listed and each value is truncated on its own (AC-4); L-11 run 4 proves a `cc` after a 4 KiB `body` is shown |
| The prompt message carries control characters | Terminal-safe output (FR-029) on every server-supplied or agent-supplied string |
