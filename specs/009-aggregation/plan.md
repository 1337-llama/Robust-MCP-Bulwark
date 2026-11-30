# Plan 009: Multi-server aggregation (`bulwark serve`)

## Approach
`serve` reuses the v0.1 gateway unchanged for each server. Today `wrap` builds a per-server pipeline (pins, analyzers, policy, secrets, audit writer) inline and calls `proxy.Run` with the client's stdin and stdout. This spec moves that setup into one function, `newServer`, that both commands call, so AC-2's equivalence holds by construction and the test only has to confirm it.

`serve` then starts one in-process `proxy.Run` per server, each over a pair of `io.Pipe`s instead of the process's stdio. A router (`internal/aggregate`) sits between the client's stdio and those pipes. It is the only new MCP logic: it answers `server/discover` and `subscriptions/listen`, merges listings, routes by prefix or URI, maps request IDs, and marks servers down or up. Everything a server sends still passes through that server's own pipeline before the router sees it.

```mermaid
flowchart LR
  C[Client stdio] --> R[internal/aggregate router]
  R -->|io.Pipe| P1[proxy.Run a: pins, analyzers, policy, secrets, audit/a] --> S1[server a]
  R -->|io.Pipe| P2[proxy.Run b: same, audit/b] --> S2[server b]
  R --> G[audit/_gateway]
```

### Alternatives considered
| Option | Why not |
|---|---|
| Spawn one `bulwark wrap` child process per server and route to their stdio | Simplest to wire, but it doubles the processes, adds a second JSON parse per hop (AC-19 budget), and makes "server down" depend on two exit codes. The in-process pipes give the same isolation of state with one binary and one parse per hop. |
| A new shared pipeline that is server-aware | It would re-implement the v0.1 controls and lose AC-2's "same as wrap" guarantee. |
| Rename resource URIs too (`bulwark://<id>/…`) | URIs are opaque to clients and may be shown to users or used by other tools; renaming breaks links. Exact routing plus refusing conflicts (AC-8, AC-11) gives the T-23 guarantee without it (decision 58). |

## Modules and files
| Path | New/Changed | Responsibility |
|---|---|---|
| `internal/config` | Changed | `Server.Command []string`, `Server.URL string` (refused until spec 012), `Limits.RestartLimit` (default 3); FR-041 ID rule for `serve` (AC-1) |
| `cmd/bulwark/server.go` | New | `newServer(cfg, id, argv, stateDir, mode)`: the per-server setup moved out of `wrap` (AC-2) |
| `cmd/bulwark/main.go` | Changed | `wrap` calls `newServer`; new `serve` subcommand and usage text (AC-1, AC-17) |
| `internal/aggregate/router.go` | New | Client loop, revision check (AC-4), method routing table (AC-10–AC-13), ID and progress mapping (AC-14) |
| `internal/aggregate/discover.go` | New | Synthesized `server/discover` (AC-5) |
| `internal/aggregate/list.go` | New | Merged snapshots, prefixing, 128-character rule, URI conflicts, Bulwark cursors (AC-6–AC-9) |
| `internal/aggregate/uri.go` | New | RFC 6570 Level 1 template matching (AC-11) |
| `internal/aggregate/listen.go` | New | `subscriptions/listen`: per-server filter split, acknowledgment merge, forwarding rules, cancel, close and re-open (AC-15) |
| `internal/aggregate/upstream.go` | New | Per-server lifecycle: start, discover with timeout, down/up, restart backoff (AC-16, AC-17) |
| `internal/aggregate/methods_test.go` | New | The 2026-07-28 method table test (AC-13) |
| `internal/pipeline/bench_test.go` | Changed | NFR-004 gate with the router hop: pipeline p97.5 plus router round-trip p97.5 < 5 ms, a union-bound limit on the p95 of the sum (AC-19) |
| `lab/suite` | Changed | `serve-enforce` condition, name rewriting, bystander check, `serve` column (AC-18) |
| `README.md` | Changed | `bulwark serve` section (AC-20) |

The router adds a small RFC 6570 Level 1 matcher in `internal/aggregate/uri.go` (AC-11); v0.1 has none, because spec 004 only reads template strings. Templates with operators never match, which keeps the matcher about 30 lines and fails closed: such a resource is still readable through `serve` when the server lists its exact URI.

## Key details
- **Routing table.** One map from method name to a handler kind: `self` (`server/discover`, `subscriptions/listen`), `merge` (the four listings), `prefix` (`tools/call`, `prompts/get`), `uri` (`resources/read`), `completion` (`completion/complete`), or `refuse`. A method missing from the map is refused. The 2026-07-28 `schema.ts` `ClientRequest` union has ten members: `server/discover`, `completion/complete`, `prompts/get`, `prompts/list`, `resources/list`, `resources/templates/list`, `resources/read`, `subscriptions/listen`, `tools/call`, `tools/list`; `ClientNotification` is only `notifications/cancelled`. `resources/subscribe`, `resources/unsubscribe`, `logging/setLevel` and `ping` are not in it, so they are refused. AC-13's test pins this list and fails if a method has no entry.
- **Prefix split.** `strings.Cut(name, "__")`: the server ID is everything before the first `__`. Because IDs can't contain `__` (AC-1), the split is unambiguous.
- **Snapshots.** Each `tools/list`, `prompts/list`, `resources/list` or `resources/templates/list` without a cursor builds a snapshot by listing every live server through its pipeline. The snapshot is stored under a random 128-bit cursor, at most 16 snapshots with the oldest evicted (AC-6), and every snapshot is dropped on any `list_changed` (AC-15d) or down/up event (AC-16). A dropped cursor gets `-32602`, so the client lists again.
- **Listens.** A client listen becomes a record `{client ID, parts: server → (upstream ID, filter part, acknowledged part, ended)}`. URI owners are resolved with AC-11's rule when the listen opens; a URI that only appears later (a new listing) is not added to an open listen, so the client opens a new one. On restart (AC-16) the router re-sends each open listen's part for that server with a new upstream ID.
- **IDs.** The router gives each forwarded request its own integer ID per server and keeps `upstreamID → (client ID, progressToken)` until the response arrives, the request is cancelled, or the server goes down (then the client gets `-32603`).
- **Restarts.** Backoff 1 s, 2 s, 4 s, capped at `restart_limit`. After the limit the server stays down until `serve` restarts. Each down and up event is written to `_gateway` and triggers `list_changed` to an open listen stream.
- **Exit.** Closing the client's stdin closes every pipe; each `proxy.Run` stops its server as in spec 002 AC-4. Exit 70 only if the router or a `newServer` call failed internally.

## Test approach
| Acceptance criterion | Test type | Location |
|---|---|---|
| AC-1 | CLI table test: missing `command`, both `command` and `url`, bad IDs, `url:` refused | `cmd/bulwark/main_test.go` |
| AC-2 | Same replay under `wrap` and `serve`; audit records compared after removing IDs and timestamps | `cmd/bulwark/serve_test.go` |
| AC-3, AC-4 | Router unit tests with fake upstreams; `_gateway` records checked | `internal/aggregate/router_test.go` |
| AC-5–AC-9 | Fake upstreams with fixed listings: merge order, pages of 100, cursors, 128-character rule, URI conflicts | `internal/aggregate/list_test.go`, `discover_test.go` |
| AC-10–AC-13 | Shadowing test (`b` exposes `a__read`), URI and completion routing, method table | `internal/aggregate/router_test.go`, `methods_test.go` |
| AC-14 | Foreign progress token dropped; cancellation reaches only the owner | `internal/aggregate/router_test.go` |
| AC-15 | One test each for a–f: filter split with no URI leak, acknowledgment merge, forwarding and `aggregate:foreign_update`, snapshot drop, cancel and close, re-open on restart | `internal/aggregate/listen_test.go` |
| AC-16, AC-17 | Fake upstream that exits; backoff with an injected clock; other server still answers; exit codes | `internal/aggregate/upstream_test.go`, `cmd/bulwark/serve_test.go` |
| AC-18 | The suite's `serve-enforce` cells in CI | `lab/suite` |
| AC-19 | Benchmark gate in CI (no `-race`) | `internal/pipeline/bench_test.go` |
| AC-20 | The README `serve` example config is parsed by a test | `cmd/bulwark/serve_test.go` |

## Risks and mitigations
| Risk | Mitigation |
|---|---|
| Moving `wrap`'s setup changes v0.1 behavior | T1 is a pure refactor; the full suite and every `cmd/bulwark` test must pass unchanged before any `serve` code lands |
| A bystander lab server reacts to listings and changes a scenario's result | The bystander check (AC-18) fails the cell; lab servers already record every call with their server name |
| Pipe deadlock if a server stops reading | Each server has its own goroutines and bounded queues (`max_outstanding_requests`); a server that doesn't answer within `gateway_request_timeout` is marked down (AC-16) |
| The router hop pushes p95 over 5 ms | One parse per hop and no extra copies; AC-19 gates it in CI |
