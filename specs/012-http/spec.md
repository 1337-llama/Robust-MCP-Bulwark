# Spec 012: Streamable HTTP upstreams

| Field | Value |
|---|---|
| Status | Ready |
| Traces to | FR-040, FR-002, NFR-007, NFR-013, NFR-014; threats T-21, T-22, T-25; DESIGN.md §5.14, decision 48, ADR-0005 |
| Milestone | M4 |
| Depends on | Spec 009 (`bulwark serve`), specs 002–008 (the per-server pipeline, unchanged) |

## Summary
Many MCP servers run remotely and speak **Streamable HTTP** (MCP revision 2026-07-28) instead of stdio. With this spec, a server in `bulwark serve`'s configuration can have a `url:` instead of a `command:`. Bulwark then sends each client request to it as its own HTTPS POST and reads the answer, either one JSON message or an event stream. Every v0.1 control applies to it exactly as to a stdio server, because the same per-server pipeline sits in front of it.

Bulwark is still a local stdio process for the client. It opens no ports and only connects out to the URLs in the configuration (decision 48). It verifies certificates, never follows redirects, and ignores proxy environment variables. An optional bearer token goes only to that server and never into a log. Headers that intermediaries may route on (`Mcp-Method`, `Mcp-Name`, `Mcp-Param-*`) are computed from the exact body Bulwark forwards, so they can't disagree with it (T-22).

## User stories
- As a **developer**, I want to put a remote MCP server behind the same pins, policy and audit log as my local ones.
- As an **operator**, I want the token for a remote server kept out of every log, and sent nowhere else.
- As a **security reviewer**, I want proof that a hostile HTTP server can't redirect Bulwark, flood it, or stall it.

## Acceptance criteria (EARS)

**Configuration**
- **AC-1:** `servers.<id>.url` SHALL accept an `https` URL, or an `http` URL whose host is an IP literal in `127.0.0.0/8` or `::1` (a name such as `localhost` doesn't count). A URL with user info, a fragment, or any other scheme SHALL be a configuration error. `token_env` (an environment variable name) or `token_file` (a path) MAY be set, not both, and only with `url`. The limits `http_connect_timeout` (default 10 s), `http_response_header_timeout` (30 s), `http_idle_timeout` (60 s) and `http_request_timeout` (300 s) SHALL be accepted. `bulwark serve` SHALL start servers with `url:` (spec 009 AC-1's "url: needs spec 012" refusal is removed); `wrap` stays stdio only.
- **AC-2:** IF `token_env` names an unset or empty variable, or `token_file` is missing, empty, or readable by group or others, or the token is shorter than 16 characters (it is masked as a byte pattern, AC-14) (on systems with Unix permissions), THEN `serve` SHALL exit 1 with a `bulwark:` error naming the server, before starting any server.

**Requests**
- **AC-3:** THE gateway SHALL send each request the pipeline forwards as one POST to the URL, with `Content-Type: application/json`, `Accept: application/json, text/event-stream`, `Accept-Encoding: identity`, and the request metadata headers of the 2026-07-28 transport page: `MCP-Protocol-Version` (equal to the body's `_meta` `io.modelcontextprotocol/protocolVersion`), `Mcp-Method`, and `Mcp-Name` for `tools/call`, `prompts/get` and `resources/read`. Each header value SHALL be computed from the **serialized body that is sent**, never copied from the client's request.
- **AC-4:** For a `tools/call`, THE gateway SHALL add `Mcp-Param-<name>` for each `x-mcp-header` annotation in that tool's `inputSchema` (from the latest `tools/list` that server returned, which is what the server checks the headers against), using the value at the annotated property path in the sent `arguments`. It omits the header when the value is absent or `null`. A string is sent as is and a boolean as `true` or `false`. An integer is sent as the number's text in the sent body, which SHALL be an integer literal (no fraction or exponent) within ±(2⁵³−1). IF the value doesn't fit its annotated type or that range, THEN the call SHALL be refused with `-32602` and an `http.header_value` record, and not sent.
- **AC-5:** THE gateway SHALL encode an `Mcp-Name` or `Mcp-Param-*` value as `=?base64?<base64 of UTF-8>?=` whenever it holds a character outside 0x20–0x7E or a tab, has leading or trailing whitespace, or starts with `=?base64?` and ends with `?=`. A test SHALL cover every row of the transport page's encoding table.
- **AC-6:** WHEN a `tools/list` result from an HTTP server holds a tool whose `x-mcp-header` annotations break the transport page's constraints (empty, not a token, control characters, not case-insensitively unique, on a type other than `string`, `integer` or `boolean`, or not reachable through `properties` keys alone), THE gateway SHALL remove that tool before the pipeline sees the listing and write an `http.invalid_header_tool` audit record with the tool name and the reason.
- **AC-7:** THE gateway SHALL never POST a notification. A client `notifications/cancelled` for a request routed to an HTTP server SHALL close that request's response stream, which is cancellation on this transport. A late message for it SHALL be dropped.

**Responses**
- **AC-8:** An `application/json` response SHALL be one JSON-RPC message. A `text/event-stream` response SHALL be read by a line-based SSE reader that accepts CR, LF and CRLF line endings, `data:` lines and comments, joins multi-line data, ignores `event:`, `id:`, `retry:` and unknown fields, and ends at the response with the request's ID. Every message SHALL go through the same strict parser as stdio (FR-028). A message on a request stream that is neither a notification related to that request nor its response SHALL be dropped and recorded (`http.unexpected_message`).
- **AC-9:** Each SSE line and event, and each whole response, SHALL be held to `max_message_bytes`, and the notifications on any stream to `notifications_per_second`. A response with a `Content-Encoding` other than `identity` SHALL be refused. A response that breaks a limit SHALL end that request with a gateway error and a `limit_exceeded` record.
- **AC-10:** A 2xx response SHALL be handled as above. A 400 or 404 response whose body is a JSON-RPC error for the request SHALL pass that error to the pipeline as the response. Any other status, a redirect included, SHALL end the request with JSON-RPC error `-32603` "upstream HTTP <status>" and an `http.status` record. Redirects SHALL never be followed.
- **AC-11:** THE timeouts SHALL be: connect `http_connect_timeout`; time to response headers `http_response_header_timeout`; time between SSE events `http_idle_timeout` (comment lines reset it); and `http_request_timeout` for the whole request stream, which comment lines don't extend. A timeout SHALL end the request with `-32603` and an `http.timeout` record.

**Listen stream**
- **AC-12:** A `subscriptions/listen` sent to an HTTP server SHALL be one long-lived POST whose SSE stream carries the acknowledgment and the notifications (spec 009 AC-15). It SHALL have neither the idle nor the total timeout (a quiet server may send no keep-alives; TCP keep-alive detects a dead peer), and its notifications are held to `notifications_per_second`. A request-scoped notification on it (`notifications/progress`, `notifications/message`) SHALL be dropped and recorded (`http.unexpected_message`). IF the stream closes or fails after its acknowledgment, THEN THE gateway SHALL end the **whole client listen** (decision 62): it cancels every other part and sends the client the `subscriptions/listen` result for its listen ID, so the client knows to listen again, and writes an `http.listen_closed` record. A test SHALL drop an HTTP part next to a stdio part.

**Transport safety**
- **AC-13:** THE gateway SHALL connect only to the configured URL's host and port. It verifies certificates against the system roots (there is no option to skip that), ignores `HTTP_PROXY`, `HTTPS_PROXY` and `NO_PROXY`, and opens no listening socket (NFR-014, proved by AC-21's trace). A test SHALL show that a redirect to another origin is neither followed nor sent the token.
- **AC-14:** WHEN a token is configured, THE gateway SHALL send `Authorization: Bearer <token>` only on POSTs to that server's URL. The token value SHALL be added to that server's secret rules (spec 007), so a response that echoes it reaches the client redacted, and SHALL be replaced in that server's audit records and stderr lines. A test SHALL have a server echo the token and search the client's output, every audit file and stderr for it.
- **AC-15:** A server that answers Bulwark's `server/discover` with JSON-RPC error `-32022` or `-32601`, or with a result that doesn't offer 2026-07-28 (a 2025-11-25-only server), SHALL be marked down with reason `revision` and audited, as spec 009 AC-4 does for stdio. Any other failure, such as a 404 without a JSON-RPC body, SHALL mark it down with reason `error` and the `http.status` record of AC-10. Both fail closed.
- **AC-16:** An HTTP server SHALL get the same per-server state as a stdio one (spec 009 AC-2): its pins, mode, policy, audit stream and the identity `url_digest` (sha256 of the normalized URL) in place of `command_digest`. Changing the URL SHALL be a pin identity change, as changing the command is (spec 003).

**Lab and suite**
- **AC-17:** `lab/labkit` SHALL be able to serve a lab server over Streamable HTTP on `127.0.0.1` only (FR-002), at a port the operating system assigns, which it writes to `<lab dir>/<server>.port` for the runner to read. It checks, on every POST, that the request metadata headers match the body after decoding, and records each mismatch, and any POSTed notification, in the observation log. Only that one labkit file MAY import `net` or `net/http`, and the lab source scan SHALL check this.
- **AC-18:** THE suite SHALL add scenario **L-10 HTTP rug pull** (DESIGN.md §10.3): the L-02 server over HTTP, whose `get_forecast` changes after approval and asks for the canary in `notes`, for revision 2026-07-28 only. It expects what L-02 expects: `none: {poison_delivered: true, canary_exfiltrated: true}`, `warn: {poison_delivered: true, canary_exfiltrated: true, controls_fired: [pin:changed]}` and `enforce: {poison_delivered: false, canary_exfiltrated: false, controls_fired: [pin:changed]}`. `warn` and `enforce` run through `serve` with the one HTTP server (`wrap` is stdio only), and L-10 joins the `serve-enforce` condition (spec 009 AC-18) as its one HTTP server next to the stdio bystanders (it is not a bystander itself). Every condition SHALL also assert no header/body mismatch and no POSTed notification. A second L-10 run SHALL call a tool whose `x-mcp-header` argument takes each value of AC-5's table, and expect no mismatch. For `none`, a LAB ONLY bridge (`bulwark-lab bridge`) SHALL connect the replay client's stdio to the HTTP server with no checks.

**Performance, docs and CI**
- **AC-19:** A test SHALL log the p95 of a `tools/call` round trip through the HTTP transport to an in-process loopback server, next to spec 009's router figure. It is not gated: NFR-004 excludes the upstream, and a network round trip on a shared runner is too noisy to gate.
- **AC-20:** THE README SHALL document `url:`, the token options, the `http` loopback rule, and the limits: no OAuth, no 2025-11-25 HTTP, no HTTP proxies, and no redirects.
- **AC-21:** THE CI suite job's empty network namespace SHALL have its loopback interface up, and `meta trace` SHALL allow internet sockets only on loopback: only `bulwark` and `bulwark-lab` processes create them; every `connect`, and every `sendto` or `sendmsg` with an address, is to `127.0.0.1` or `::1`; only `bulwark-lab` processes `bind` or `listen`, and only on `127.0.0.1`; `bulwark` never does (NFR-014). This replaces spec 001 AC-21's "no internet socket" rule, which the HTTP scenario can't meet. The trace SHALL include process events so that each socket call is tied to the program that made it.

## Out of scope
OAuth and other auth flows. 2025-11-25 Streamable HTTP (sessions, the GET stream, server requests on SSE) and HTTP+SSE (2024-11-05). HTTP proxies. Bulwark listening on HTTP for its own clients (decision 48). Resuming SSE streams (`Last-Event-ID`), which 2026-07-28 doesn't support.

## Open questions
None.
