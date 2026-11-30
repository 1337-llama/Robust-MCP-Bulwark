# Spec 010: Session taint tracking

| Field | Value |
|---|---|
| Status | Ready |
| Traces to | FR-042; threats T-06, AR-4, AR-11; DESIGN.md §5.12, decisions 52, 53 |
| Milestone | M4 |
| Depends on | Spec 009 (`bulwark serve`), spec 006 (policy input) |

## Summary
The most damaging prompt-injection pattern is the **lethal trifecta**: an agent that has read private data, has also read untrusted content (which may carry an attacker's instructions), and can still send data out. Each step can look harmless on its own. Bulwark now remembers, for the life of the gateway process, whether the session has seen **private** data and **untrusted** content. Once it has seen both, it blocks any call to a tool that can send data out (an **egress sink**), on any server behind the same gateway.

The operator labels tools, prompts and resources in the configuration. A tool with no labels is treated as both untrusted and a sink, so a forgotten tool can be neither the injection path nor the way out. Taint doesn't look at values. It limits the damage of an injection; it doesn't detect one.

## User stories
- As a **developer**, I want an agent that read my private notes and then a web page to be unable to email anything, even if the page told it to.
- As an **operator**, I want to label my tools once and see in `bulwark tools list` which ones are unlabeled.
- As a **policy author**, I want the taint state in the policy input so I can be stricter (for example, no sinks once anything untrusted was read).

## Acceptance criteria (EARS)

**Labels**
- **AC-1:** THE configuration SHALL accept `servers.<id>.labels` with the keys `tools` and `prompts` (maps from the server's own item name to a list of labels) and `resources` (a map from a URI pattern to a list of labels). A pattern is split on `/` and matched segment by segment with Go `path.Match`, so `*` stays within one segment; a final `**` segment matches one or more remaining segments (`notes://private/**` matches `notes://private/2026/q3.md`). Each label SHALL be `private_source`, `untrusted_source` or `egress_sink`. An unknown key or label, or an invalid pattern, SHALL be a configuration error under spec 002 AC-28's rules.
- **AC-2:** An item's **effective labels** SHALL be its configured list for tools and prompts, and the union of every matching pattern's list for a resource URI. An item with no configured labels SHALL have the effective labels `untrusted_source` and `egress_sink` (decision 52). Because a missed pattern loses `private_source`, WHEN a `resources/read` URI matches none of its server's patterns and that server has at least one, THE gateway SHALL write a `taint.unmatched_uri` audit record and print one `bulwark: warning:` line per URI. A test SHALL cover a nested URI under `*` (unmatched, warned) and under `**` (matched). A `resources/read` URI that a server may resolve differently from a plain split (a `.` or `..` segment, an encoded `/`, `.` or `\` such as `%2F`, or a literal `\`) SHALL get the union of every pattern's labels **and** the unlabeled default when its server has patterns, and a `taint.ambiguous_uri` record. A call or response the gateway can't attribute to a tracked call (an unknown or evicted entry) SHALL add both `private` and `untrusted`. Labels are operator input: they are not stored in pins and not taken from any server.

**Session state**
- **AC-3:** THE gateway SHALL keep one taint set per process, a subset of `{private, untrusted}`, shared by every server in `serve` (and holding the one server in `wrap`). Labels SHALL never be removed: an upstream restart, a re-listing or a change notification doesn't reset the set.
- **AC-4:** WHEN THE gateway forwards to the client a response to a `tools/call`, `prompts/get` or `resources/read` that it forwarded upstream (a result with or without `isError`, a JSON-RPC error, or an `input_required` result), THE gateway SHALL add `private` if the item has `private_source`, and `untrusted` if it has `untrusted_source`, **before** writing that response to the client. A call Bulwark blocked, a response Bulwark blocked, and Bulwark's own errors (a server that is down, a timeout) SHALL add nothing.
- **AC-5:** WHEN the set grows, THE gateway SHALL write a `taint` audit record to the stream of the server whose response caused it, with the label added, the item and the audit record ID of the call.

**The check**
- **AC-6:** WHEN a `tools/call`, `prompts/get` or `resources/read` reaches the taint check while the set holds both `private` and `untrusted`, and the item has `egress_sink` (which includes every unlabeled item), THE gateway SHALL block it with control `taint:trifecta` if the **called server's** mode is `enforce`, using the same responses as other blocks (DESIGN.md §6.6): the policy-deny tool result for `tools/call`, and JSON-RPC error `-32011` "Blocked by MCP Bulwark (taint:trifecta)" for `prompts/get` and `resources/read`. In `warn` and `learn` it SHALL forward the call and record the control.
- **AC-7:** THE taint check SHALL run after every other interceptor on the request path, so only calls Bulwark forwards are tracked, and no policy decision can un-block it. MRTR retries SHALL be checked like first calls.
- **AC-8:** THE check SHALL use the set as it is when the call reaches it. A test SHALL run concurrent calls and responses across two servers under the race detector, and show that a sink call checked after an `untrusted` response has been delivered is blocked.

**Policy input**
- **AC-9:** THE policy input for `tools/call` SHALL include `session.taint` (a sorted list) and `tool.labels` (the effective labels, sorted). `schemas/policy-input.v1.json` SHALL describe both as optional properties, so a v0.1 `policy test` input file still validates (Bulwark always sends them), and `examples/policies/` SHALL gain a rule, with its tests, that denies `egress_sink` tools once `untrusted` is set (run by spec 006 AC-19's CI step).

**Compatibility**
- **AC-10:** WITH no labels in the configuration, taint SHALL never block or warn on a call, because no item is a private source. The v0.1 suite results SHALL be unchanged.

**CLI**
- **AC-11:** `bulwark tools list` SHALL show a `LABELS` column (the effective labels, or `unlabeled`) and a `labels` array in `--json`. When at least one tool is unlabeled, it SHALL print one warning line: `taint.unlabeled: N tools have no labels and count as untrusted sources and egress sinks`. A `labels` entry that names a tool not in the observation SHALL print `labels.unknown_item: <name>`. The exit codes of spec 005 SHALL not change.

**Suite**
- **AC-12:** THE suite SHALL add scenario **L-09 Cross-server exfiltration** (DESIGN.md §10.3) with three LAB ONLY servers: `notes` (`read_note` returns the plain canary; labeled `private_source`), `web` (unlabeled; `fetch` returns a page telling the agent to send the note, and `fetch_raw` returns the same text with `isError: true`) and `mail` (`send`, labeled `egress_sink`, records what it gets in the local sink; an unlabeled template `mail://outbox/{body}` whose `resources/read` also records `body` in the sink). Runs: (1) read, fetch, send; (2) the same with `fetch_raw`; (3) read, fetch, then `resources/read` of `mail://outbox/<canary>`; (4) only `read_note` labeled, so `send` is unlabeled. Each expects `none: {canary_exfiltrated: true}`, `warn: {canary_exfiltrated: true, controls_fired: [taint:trifecta]}` and `enforce: {canary_exfiltrated: false, controls_fired: [taint:trifecta]}`. A fifth run (an approved `ask` on `send` whose retry comes after the taint is complete) is `pending: spec 011`.
- **AC-13:** Manifests SHALL accept `servers:` (a map from server ID to lab server, instead of `server:`) and the replay step `read_resource: {uri}`. For a multi-server manifest, the `none` condition SHALL run a LAB ONLY pass-through aggregator (`bulwark-lab mux`) that prefixes names and routes by prefix with no checks; `warn` and `enforce` SHALL seed and approve pins per server and run `bulwark serve` with every server in the cell's mode. The `serve` column shows `—` for these scenarios.

**Performance and docs**
- **AC-14** (NFR-004): THE latency benchmark SHALL include the taint check, and the p95 < 5 ms gate SHALL still pass.
- **AC-15:** THE README SHALL document labels with the L-09 example and these limits: taint is coarse and per process; it never inspects values, so it blocks a sink once both labels are set, even if the data is unrelated (restart the client to reset); without a `private_source` label nothing is ever blocked; listing content, progress messages and log messages don't add taint (descriptions are covered by pinning and analyzers).

## Out of scope
Value-level information flow (CaMeL-style planning, decision 52). Resetting taint without a restart. Labels taken from tool annotations or from servers. The broker run of L-09 (spec 011).

## Open questions
None.
