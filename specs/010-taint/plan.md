# Plan 010: Session taint tracking

## Approach
Taint is a small piece of state plus one interceptor. `internal/taint` holds the set (two booleans behind a mutex) and turns configured labels into effective labels. A new `pipeline.Taint` interceptor goes **last** in each server's chain, after `Policy`. On the request path it checks the call and remembers the request's item by request ID. On the response path it looks up that ID, adds the item's source labels, and lets the response through. `newServer` (spec 009) takes a `*taint.Set`: `wrap` creates one, and `serve` creates one and passes it to every server.

Putting the interceptor last does two things. A request that reaches it will be forwarded (or blocked by taint itself), so a call another control blocked is never tracked (AC-4). And a response that reaches it has passed every other check, so a response Bulwark blocked adds nothing. DESIGN.md §5.12 said "before policy". The reason it gave (policy can't un-block a taint block) holds either way, and §5.12 is updated to match.

```mermaid
sequenceDiagram
  participant C as Client
  participant N as notes pipeline
  participant W as web pipeline
  participant M as mail pipeline
  participant T as taint.Set (one per process)
  C->>N: notes__read_note
  N-->>C: canary (response passes Taint)
  N->>T: add private
  C->>W: web__fetch (unlabeled)
  W-->>C: injected page
  W->>T: add untrusted
  C->>M: mail__send (egress_sink)
  M->>T: holds private and untrusted?
  M-->>C: Blocked by MCP Bulwark (taint:trifecta)
```

### Alternatives considered
| Option | Why not |
|---|---|
| Taint in the router only (spec 009), not in each pipeline | `wrap` would lose taint, and the router would need a second copy of the mode and blocked-call logic |
| Taint before `Policy` (as §5.12 first said) | A call that policy then blocks would leave a pending entry with no response to clear it. Last place gives the same guarantee with no cleanup |
| Value-level tracking (does the canary appear in the arguments?) | Defeated by any encoding, and it needs the private values in memory. Decision 52 chose coarse labels |
| Labels from `annotations` (`openWorldHint`, `readOnlyHint`) | Annotations come from the server, which is the party we don't trust (spec 006 decision 39). Labels stay operator input |

## Modules and files
| Path | New/Changed | Responsibility |
|---|---|---|
| `internal/config` | Changed | `Server.Labels` with `tools`, `prompts` and `resources` maps; validation (AC-1) |
| `internal/taint` | New | `Set` (Add, Has, Sorted), `Labels.For(method, item)` with the unlabeled default, the segment matcher with final `**`, and the resource pattern union (AC-1–AC-3) |
| `internal/pipeline/taint.go` | New | The interceptor: check, pending map by request ID (capped at `max_outstanding_requests`), growth on response, `taint` audit event (AC-4–AC-8) |
| `internal/policy/input.go`, `schemas/policy-input.v1.json`, `examples/policies/` | Changed | `session.taint` and `tool.labels` (optional in the schema, always sent); the example sink rule (AC-9) |
| `cmd/bulwark/server.go` | Changed | `newServer` takes the shared `*taint.Set` and appends `pipeline.Taint` last |
| `cmd/bulwark/tools.go` | Changed | `LABELS` column, `--json` `labels`, the two warnings (AC-11) |
| `lab/servers/l09notes`, `l09web`, `l09mail`, `lab/scenarios/L-09.yaml` | New | LAB ONLY servers and the manifest (AC-12) |
| `lab/manifest`, `lab/replay` | Changed | `servers:` and `read_resource` (AC-13) |
| `lab/cmd/bulwark-lab` `mux` | New | LAB ONLY pass-through aggregator for `none` (AC-13) |
| `lab/suite` | Changed | Multi-server cells: per-server observation and approval, `serve` config (AC-13) |
| `README.md` | Changed | Labels section and limits (AC-15) |

## Key details
- **Pending map.** `request ID → effective labels`, set on the request path and removed on the response. The proxy already caps outstanding requests (`max_outstanding_requests`), so the map can't grow past it. A response with no entry adds `untrusted` (fail safe). In `serve`, request IDs are the router's own per-server IDs (spec 009 AC-14), so they can't collide.
- **Response kinds.** `result` (including `isError` and `input_required`) and `error` both add labels. Notifications never do.
- **Mode.** The interceptor reads `Session.Mode`, which is that server's mode, so the called server's mode decides (AC-6).
- **Blocked response.** `tools/call` reuses the policy-deny builder. `prompts/get` and `resources/read` have no `isError` result form, so they reuse the `-32011` builder that blocked MRTR retries already use (§6.6).
- **Patterns.** About 15 lines on top of `path.Match`: split both on `/`, match segment by segment, and let a final `**` take the rest. A server with patterns that a read URI misses gets a `taint.unmatched_uri` record, because that is the one case where a missing label fails open (the item loses `private_source`).
- **The `mux`.** About 100 lines. It reads `--server id=labserver` pairs, starts each lab server, merges `tools/list` with `id__` prefixes, routes `tools/call` by prefix, and passes resource and listen traffic to the one server that has resources. It is never shipped in the user archive (spec 008 AC-4 lists only `bulwark`).
- **Approve per server.** For each server ID, the runner runs the observation pass with `bulwark wrap --server-id <id>` and then `Approve(bulwark, state, id, setup)`. Spec 009 AC-2 makes those pins valid under `serve`.

## Test approach
| Acceptance criterion | Test type | Location |
|---|---|---|
| AC-1, AC-2 | Config table tests; `Labels.For` table test with `*`, a nested URI, `**`, the union and the unlabeled default; the `taint.unmatched_uri` record | `internal/config`, `internal/taint`, `internal/pipeline/taint_test.go` |
| AC-3–AC-7 | Interceptor tests with fake responses: each response kind, a blocked call, a blocked response, each mode, an MRTR retry | `internal/pipeline/taint_test.go` |
| AC-5 | `taint` record contents and stream | `internal/pipeline/taint_test.go` |
| AC-8 | Two fake servers, concurrent traffic, `-race` | `internal/aggregate/taint_race_test.go` |
| AC-9 | Policy input golden plus schema validation; the new example rule under `bulwark policy test` | `internal/policy`, `examples/policies/` |
| AC-10 | The v0.1 suite cells, unchanged, in CI | `lab/suite` |
| AC-11 | `tools list` golden output, text and JSON | `cmd/bulwark/tools_test.go` |
| AC-12, AC-13 | The L-09 cells in CI; `mux` unit test | `lab/suite`, `lab/cmd/bulwark-lab` |
| AC-14 | Benchmark gate | `internal/pipeline/bench_test.go` |
| AC-15 | README section exists and its example config parses | `cmd/bulwark/serve_test.go` |

## Risks and mitigations
| Risk | Mitigation |
|---|---|
| False positives make taint annoying, so operators stop labeling private sources | The README says what blocks and why, and `tools list` shows labels. `warn` mode records `taint:trifecta` without blocking, so an operator can watch first |
| The lab `mux` hides a difference from a real client | `none` only needs the attack to work without Bulwark; the `warn` and `enforce` cells use the real `serve` |
| A race between a response adding a label and a sink call | AC-8's test; the label is added before the response is written to the client, so the client can't act on the data first |
