# Spec 009: Multi-server aggregation (`bulwark serve`)

| Field | Value |
|---|---|
| Status | Ready |
| Traces to | FR-041, FR-036; threat T-23; DESIGN.md §5.11, decisions 51, 53, 57, 58 |
| Milestone | M4 |
| Depends on | Specs 002–008 (the v0.1 gateway, unchanged per server) |

## Summary
`bulwark serve` runs **one gateway for several servers**. The client starts it once over stdio and sees one MCP server. Behind it, every configured server keeps its own v0.1 protections: its own pins, analyzers, policy, secrets checks, mode and audit stream. Tools and prompts are exposed as `<server_id>__<name>`, and a call reaches a server only through its prefix, so one server can't shadow another's tool (T-23).

This spec covers stdio upstreams only (`command:`). Taint tracking (spec 010) builds on it, because the private source and the sink must be in one gateway (decision 53). HTTP upstreams come in spec 012.

## User stories
- As a **developer** with five MCP servers, I want one Bulwark entry in my client instead of five, and each server still protected as before.
- As a **security reviewer**, I want a malicious server unable to receive calls meant for another server, whatever it names its tools.
- As an **operator**, I want one server crashing to leave the others working.

## Acceptance criteria (EARS)

**Configuration and startup**
- **AC-1:** WHEN `bulwark serve` starts, THE gateway SHALL start every server in the configuration that has `command:` (a non-empty argv list), and SHALL exit 1 with a `bulwark:` error IF no server has one, IF a server has both `command` and `url`, or IF a server ID breaks FR-041's rule (it must match `^[A-Za-z0-9._-]+$`, must not contain `__`, start with `_` or end in `_`, and is otherwise subject to spec 003's server ID checks). A server with `url:` SHALL be refused with "url: needs spec 012" until spec 012 lands.
- **AC-2:** Each server SHALL get exactly what `bulwark wrap --server-id <id> --mode <its mode> -- <command>` gives it in v0.1: its own pin store `pins/<id>.json`, observation file, audit stream `audit/<id>/`, command digest, `arg_roles`, mode (default `warn`) and pipeline. A test SHALL compare the audit records of one server under `wrap` and under `serve` for the same replay and find them equal except for what differs by construction: timestamps, request IDs and sequence numbers, the hash chain, the argument MAC (keyed per state directory), the server ID, the configuration digest, and `serve`'s own `server/discover` probe (AC-4).
- **AC-3:** THE gateway SHALL write router events to `audit/_gateway/`: `start` (the server IDs and the configuration digest), routing refusals, URI conflicts, server down and up, and `stop`.

**Revision (decision 57)**
- **AC-4:** `serve` SHALL speak only revision 2026-07-28. A client `initialize`, or any request whose `_meta` `io.modelcontextprotocol/protocolVersion` is not `2026-07-28`, SHALL get `UnsupportedProtocolVersionError` (`-32022`) with `error.data` `{supported: ["2026-07-28"], requested: <the client's value>}`, in every mode, and an audit record. An upstream whose `server/discover` fails with `-32022` or `Method not found` SHALL be marked down (AC-16) with reason `revision`.

**Discovery**
- **AC-5:** THE gateway SHALL answer the client's `server/discover` itself with: `supportedVersions: ["2026-07-28"]`; `capabilities` the union of the live upstreams' `tools`, `prompts`, `resources` and `completions` capabilities with their flags, leaving out every other capability (experimental or unknown), since nothing routes it; `instructions` the concatenation, in configuration order, of each live server's instructions **as that server's pipeline forwarded them** (so stripped or reduced per spec 003 AC-13 and spec 004), each under a line `[<server_id>]`, omitted when none remain; `ttlMs` the smallest upstream value (spec 003 AC-16 normalization), and `cacheScope` `private` if any upstream's is; and `_meta` `io.modelcontextprotocol/serverInfo` `{name: "bulwark", version}`.

**Listings and names (FR-041, decisions 51, 58)**
- **AC-6:** WHEN the client sends `tools/list` or `prompts/list` without a `cursor`, THE gateway SHALL list every live server in full through that server's pipeline (so each server's pin view applies), prefix each name with `<server_id>__`, and return the merged list in configuration order, in pages of 100 with Bulwark's own opaque `nextCursor`. A `cursor` from Bulwark returns the next page of that snapshot. THE gateway SHALL keep at most 16 snapshots and evict the oldest; an unknown or evicted cursor gets `-32602`, so the client lists again. Each upstream listing is bounded by spec 003 AC-15c.
- **AC-7:** IF a prefixed name is longer than 128 characters, THEN THE gateway SHALL leave it out of the listing and record `aggregate:name_too_long` in `_gateway`.
- **AC-8:** WHEN the client sends `resources/list` or `resources/templates/list`, THE gateway SHALL merge them the same way **without** renaming URIs. A URI listed by two servers, or a URI template string declared by two servers, SHALL be left out for both and recorded as `aggregate:uri_conflict`.
- **AC-9:** `nextCursor`, `ttlMs` and `cacheScope` of the merged result SHALL follow AC-5's rules; every other result member SHALL come from Bulwark, not from an upstream.

**Routing (T-23)**
- **AC-10:** WHEN the client sends `tools/call` or `prompts/get`, THE gateway SHALL route it by the prefix up to the **first** `__`, strip the prefix, and pass the call to that server's pipeline. IF no live server has that ID, THEN it SHALL answer `-32602` `Unknown tool: <name>` (or `Unknown prompt`) without contacting any server. A test SHALL show that server `b` exposing a tool named `a__read` is reachable only as `b__a__read`, and that a call to `a__read` goes to server `a`.
- **AC-11:** WHEN the client sends `resources/read`, THE gateway SHALL route it to the one server that claims its URI, by listing that exact URI in the current snapshot or by a template that matches it (RFC 6570 Level 1 only: each `{var}` matches one or more characters other than `/`, `?` and `#`; a template with any operator, such as `{+var}` or `{?q}`, never matches). If more than one server claims it, it SHALL refuse with `-32602` and record `aggregate:uri_conflict`, so a server can't capture another server's template by listing one of its URIs (T-23); this doesn't depend on whether the other claimant is up. If none does, it SHALL refuse with `-32602` and record `aggregate:unknown_uri`. If the one claimant is down, the request gets `-32603` (AC-16).
- **AC-12:** WHEN the client sends `completion/complete`, THE gateway SHALL route a `ref/prompt` by its `name` prefix (AC-10), stripping the prefix, and a `ref/resource` to the one server that declared that exact template string, or else by its `uri` under AC-11.
- **AC-13:** `server/discover` and `subscriptions/listen` SHALL be answered by Bulwark (AC-5, AC-15). Any other client request, including the removed `resources/subscribe`, `resources/unsubscribe`, `logging/setLevel` and `ping`, SHALL be refused with `-32601` `Method not found` and an audit record. A client notification other than `notifications/cancelled` SHALL be dropped and audited. **No client message SHALL be sent to more than one server**, except the parts of a `subscriptions/listen` and its cancellation (AC-15). A table test SHALL list every `ClientRequest` and `ClientNotification` in the 2026-07-28 `schema.ts` and its routing.

**IDs, progress and cancellation**
- **AC-14:** THE gateway SHALL send each routed request upstream with an ID of its own and map the response back to the client's ID. A `progressToken` SHALL be forwarded only to the routed server, and a `notifications/progress` SHALL reach the client only from the server holding the request that token belongs to; any other SHALL be dropped and recorded (`aggregate:foreign_progress`). A client `notifications/cancelled` SHALL go only to the server holding that request (for a listen, see AC-15). A server's `notifications/message` (deprecated in 2026-07-28, requested per request with `io.modelcontextprotocol/logLevel`) SHALL reach the client only while that server holds a client request; otherwise it is dropped.

**Change notifications**
- **AC-15:** WHEN the client sends `subscriptions/listen`, THE gateway SHALL open one upstream listen per live server whose part of the filter is not empty, and SHALL never send one server's resource URIs to another:
  - **a. Split.** Each boolean (`toolsListChanged`, `promptsListChanged`, `resourcesListChanged`) goes to every live server that advertises the matching capability. Each URI in `resourceSubscriptions` goes only to its owner under AC-11's rule; a URI with no single owner goes nowhere and is recorded (`aggregate:unknown_uri` or `aggregate:uri_conflict`).
  - **b. Acknowledge.** THE gateway SHALL send the client one `notifications/subscriptions/acknowledged` once every upstream part has acknowledged, failed, or timed out (`limits.gateway_request_timeout`). It holds a boolean type if at least one upstream acknowledged it, and a URI if its owner acknowledged it. No notification for that listen reaches the client before it.
  - **c. Forward.** Upstream notifications on a listen SHALL carry the **client's** listen ID in `io.modelcontextprotocol/subscriptionId`. A `*/list_changed` is forwarded only from a server that acknowledged that type. A `notifications/resources/updated` is forwarded only if its `uri` is a URI that server acknowledged on that listen or a sub-resource of one (it starts with that URI followed by `/`; 2026-07-28 `ResourceUpdatedNotificationParams.uri`), and only if it doesn't route to another server under AC-11; otherwise it is dropped and recorded (`aggregate:foreign_update`). At most 256 notifications per listen are held before the acknowledgment; the number dropped past that is recorded (`aggregate:listen_buffer_full`).
  - **d. Invalidate.** An upstream `list_changed` (tools, prompts or resources) of a type that server acknowledged SHALL drop every snapshot (AC-6). Any other is dropped and invalidates nothing, so a server can't force relistings by sending them.
  - **e. Cancel and close.** A client `notifications/cancelled` for the listen ID SHALL be sent to every upstream part of that listen. An upstream that ends its part (a `subscriptions/listen` result or its own `notifications/cancelled` for that listen) ends only that part; when every part has ended, the client gets a `subscriptions/listen` result for its listen ID.
  - **f. Restart.** WHEN a server comes back up (AC-16), THE gateway SHALL re-open that server's part of every open listen and send the client the `list_changed` types it subscribed to.
  - Each of a–f SHALL have its own test.

**Failure isolation**
- **AC-16:** IF a server fails to start, exits, or doesn't answer Bulwark's `server/discover` within `limits.gateway_request_timeout`, THEN THE gateway SHALL mark it down: its items leave every later listing, a client with an open listen stream gets `notifications/tools/list_changed` (and the prompt and resource forms the client subscribed to), and requests routed to it get `-32603` `server <id> unavailable`. The other servers SHALL keep working. A stdio server that exits SHALL be restarted with backoff (1 s, 2 s, 4 s) at most `limits.restart_limit` times (default 3).
- **AC-17:** WHEN the client closes stdin, THE gateway SHALL stop every server as `wrap` does (spec 002 AC-4, per server) and exit 0, or 70 if Bulwark itself failed.

**Suite, docs and performance**
- **AC-18:** THE suite SHALL add a condition **`serve-enforce`**. For each of L-01…L-08 at revision 2026-07-28, it runs the scenario's lab server as server ID `<scenario>` (for example `L-01`) in `enforce` mode, with the other seven lab servers configured alongside in `warn` mode as bystanders, all behind one `bulwark serve`. Replay tool and prompt names are rewritten to `<scenario>__<name>`. Each scenario's observables and fired controls SHALL equal its `enforce` results, and no bystander SHALL receive a `tools/call`, `prompts/get` or `resources/read`. The results table gets a `serve` column.
- **AC-19** (NFR-004): THE latency benchmark SHALL include the router hop, and the p95 < 5 ms gate SHALL still pass.
- **AC-20:** THE README SHALL document `bulwark serve` with a client configuration example, the naming rule, and that `serve` is 2026-07-28 only.

## Out of scope
Taint (spec 010), the approval broker (spec 011), HTTP upstreams (spec 012), prompt and template pinning (spec 014). A per-server `restart` command. Translating 2025-11-25 (decision 57).

## Open questions
None.
