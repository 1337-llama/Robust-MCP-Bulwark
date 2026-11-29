# ADR-0005: v0.2 HTTP: outbound to configured upstreams only

| Field | Value |
|---|---|
| Status | Proposed (design 04) |
| Date | 2026-11-29 |
| Design sections | DESIGN.md §1.2.1, §2, §7.4 (T-21, T-22), §14 decisions 48–50; T-25 |
| Requirements affected | FR-040, NFR-007, NFR-014 |

## Context
Remote MCP servers (SaaS tools, internal platforms) speak Streamable HTTP, so v0.2 must reach them. v0.1's strongest attack-surface property is that the gateway opens no listener and makes no connection (NFR-014), which CI checks with a syscall trace and an import check. HTTP could enter on either side of Bulwark: **towards the client** (Bulwark as an HTTP server), **towards the upstream** (Bulwark as an HTTP client), or both. The 2026-07-28 Streamable HTTP transport is POST-only, with no protocol sessions, no GET stream and no server requests on SSE ([transport page](https://modelcontextprotocol.io/specification/2026-07-28/basic/transports/streamable-http), read in the specification repository at commit `1f91d49`, 2026-11-29). The 2025-11-25 form has all three.

## Options considered
| Option | Pros | Cons | Fit with NFRs |
|---|---|---|---|
| **A. Outbound only, 2026-07-28 only** | No listener, so no DNS rebinding, `Origin` checks or client auth to get right; one small HTTP client package; clients keep starting Bulwark over stdio as today | Clients that only speak HTTP to a gateway (no stdio) can't use Bulwark; 2025-11-25-only remote servers are refused | NFR-014 amended narrowly (outbound to configured URLs only; still traced in CI); NFR-007 holds for everything not configured |
| B. Outbound, both revisions | Reaches older remote servers too | Sessions (`Mcp-Session-Id`), the GET stream, resumable streams and server requests on SSE: roughly a second transport to secure and test; the server-request path is the one MRTR exists to remove | Same as A, with much more surface |
| C. Bulwark as an HTTP server (listener) as well | Lets remote or web clients use Bulwark | A listener needs `Origin` validation, localhost binding, client authentication and DoS limits: a new boundary, and NFR-014's core property is gone | Breaks NFR-014 |
| D. Defer HTTP to v0.3 | No new surface | Remote servers, the main reason users want a gateway, stay unprotected | Holds every NFR, but misses M4 |

## Decision
We will implement **option A**. Bulwark stays a stdio process for the client. For an upstream configured with `url:`, it acts as a Streamable HTTP **client** under revision 2026-07-28 only:

- One package, `internal/upstream/httpup`, may import `net/http`. The import check (NFR-014) exempts only that package.
- Only configured URLs are contacted. Redirects are not followed. `https` is required, except `http` to a loopback IP literal (`127.0.0.0/8` or `::1`, used by the lab), and certificate verification can't be turned off.
- A client's `notifications/cancelled` for an HTTP-routed request closes that request's response stream instead of being POSTed, as the transport page specifies.
- Responses are held to NFR-013's limits per SSE event and per response, with connect, read and idle timeouts (T-25).
- Authentication is an optional static bearer token per server, read from `token_env` or `token_file`. It is sent only to that server's origin and redacted from the audit log and stderr. No OAuth flow in v0.2.
- The request metadata headers are derived from the body Bulwark forwards, after inspection, so headers and body can't disagree (T-22), and `Mcp-Name` and `Mcp-Param-*` values use the Base64 sentinel encoding where the page requires it. A tool whose `x-mcp-header` annotations are invalid is dropped from listings, as the transport page requires of clients.
- A server that answers only as 2025-11-25 is refused in `enforce` and audited in `learn` and `warn`, consistent with FR-036.

## Consequences
- **Easier:** the threat model gains one boundary (TB6) instead of two, and CI can still prove "no listener" with the syscall trace.
- **Harder:** lab scenarios need loopback HTTP servers (FR-002 amended), and the Linux trace must allow `connect` to the runner-assigned loopback port only.
- **Follow-up:** spec 012 owns the package, the config fields, the token handling and scenario L-10.
- **Revisit** if users ask to put Bulwark in front of HTTP-only clients (option C), or if 2025-11-25-only remote servers turn out to be common (option B).
