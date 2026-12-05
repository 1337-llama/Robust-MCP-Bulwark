# Plan 012: Streamable HTTP upstreams

## Approach
The HTTP transport looks to the rest of Bulwark exactly like a child process. `internal/upstream/httpup` provides `Run(ctx, Config, stdin io.Reader, stdout io.Writer)`: it reads the JSON-RPC lines the per-server proxy would write to a child's stdin, and writes back the lines a child would print. `proxy.Run` gets one new option, `Transport`, used in place of `exec` when set. The pipeline, the router (spec 009) and the audit code don't change, and every v0.1 control applies unchanged (AC-16).

Inside `httpup`, each request line becomes one POST (AC-3–AC-5). Responses are read by a small SSE reader into lines on `stdout` (AC-8–AC-11). Notifications on `stdin` are never POSTed: a `notifications/cancelled` closes the matching request's stream instead (AC-7). `tools/list` responses are inspected on the way back, to drop invalid `x-mcp-header` tools (AC-6) and to keep the annotations `Mcp-Param-*` needs (AC-4). A `subscriptions/listen` is an ordinary request with no idle or total timeout. When its stream ends, `httpup` writes a `-32603` error response for the listen ID. The router marks HTTP upstreams (`Upstream.HTTP`), and when such a part ends after its acknowledgment it ends the whole client listen: it cancels the other parts and sends the client its listen result (AC-12). A stdio part that ends keeps spec 009's per-part rule, since that is the server's own choice, not a lost connection.

```mermaid
flowchart LR
  C[client stdio] --> R[router, spec 009]
  R --> P1[proxy + pipeline: stdio server]
  R --> P2[proxy + pipeline: HTTP server]
  P1 -->|exec| S1[child process]
  P2 -->|Transport| H[httpup.Run]
  H -->|POST per request| U[(https upstream)]
  U -->|JSON or SSE| H
```

The client of `net/http` is configured once per server:
- `Transport.Proxy = nil` (no proxy environment).
- `DialContext` with `http_connect_timeout`, and `ResponseHeaderTimeout`.
- `DisableCompression`, with `Accept-Encoding: identity` set by hand.
- TLS with the system roots.
- `CheckRedirect` returning `http.ErrUseLastResponse`, so a 3xx is just a status (AC-10, AC-13).

The idle and total timeouts wrap the body reader (AC-11).

### Alternatives considered
| Option | Why not |
|---|---|
| DESIGN.md §5.14's `Upstream` interface (`Send/Recv/Cancel/Close`), with the v0.1 child-process code moved behind it | It touches every line of the tested v0.1 proxy for no behavior change. A stdio-shaped adapter needs one option in `proxy.Run` and keeps `wrap` byte-for-byte as it is. §5.14's Interface row is updated |
| Reopen a dropped listen stream with backoff (DESIGN.md §5.14), with synthetic `list_changed` and `resources/updated` for what the part held | Works, but adds a retry loop, a give-up rule and a synthetic-event path for a stream that, without an idle timeout, drops only when the server or a middlebox closes it. Ending the listen is one rule and the client re-lists anyway when it listens again. §5.14's row is updated |
| End only the HTTP part (spec 009's per-part rule) | Silent whenever another server has a part, which is the normal `serve` setup: the client keeps a listen that no longer covers that server (found in review) |
| Support `url:` in `wrap` too | `wrap -- <command>` is the v0.1 interface, and its argument is a command. One gateway shape for HTTP keeps the tests and docs smaller. A single HTTP server runs under `serve` with one entry |
| Take `Mcp-Param-*` annotations from the listing Bulwark delivered to the client | In `enforce` a changed tool is withheld from the client, so the delivered listing can be older than what the server checks against; the server's own latest listing is the one its header check uses |
| Use the go-sdk's client transport | It owns the connection, retries and session handling, and none of the limits, the header derivation from the sent body, or the no-proxy rule can be guaranteed through it. The lab uses the go-sdk's **server** handler, so the gateway is tested against an independent implementation |
| OAuth | Out of scope for v0.2 (spec Out of scope); a static bearer token covers lab and many hosted servers |

## Modules and files
| Path | New/Changed | Responsibility |
|---|---|---|
| `internal/config`, `schemas/config.v1.json` | Changed | `url` rules, `token_env`, `token_file`, the four `http_*` timeouts (AC-1, AC-2) |
| `internal/upstream/httpup/headers.go` | New | Header derivation from the sent body, the Base64 sentinel, `x-mcp-header` validation and paths (AC-3–AC-6) |
| `internal/upstream/httpup/sse.go` | New | Line-based SSE reader with limits (AC-8, AC-9) |
| `internal/upstream/httpup/httpup.go` | New | `Run`: one goroutine per POST, cancel by closing the body, status handling, timeouts, listen, token (AC-3, AC-7, AC-10–AC-14). The only gateway file that imports `net` or `net/http` |
| `internal/aggregate` | Changed | `Upstream.HTTP`; a dropped HTTP part ends the whole client listen (AC-12) |
| `internal/proxy/proxy.go` | Changed | `Options.Transport`; `url_digest` in the start record (AC-16) |
| `internal/pipeline/secrets.go`, `internal/redact` | Changed | Extra literal values per server (AC-14) |
| `cmd/bulwark/serve.go`, `server.go` | Changed | Start `url:` servers, token loading, the `url_digest` identity, the audit and stderr token filter (AC-1, AC-2, AC-14–AC-16) |
| `cmd/bulwark/imports_test.go` | Changed | Allow `net` and `net/http` in `httpup` only |
| `lab/labkit/http.go` | New | LAB ONLY: the go-sdk `StreamableHTTPHandler` (stateless) on `127.0.0.1:0` behind a header check that records mismatches and POSTed notifications; the port file; the bridge client (AC-17, AC-18) |
| `lab/cmd/bulwark-lab` | Changed | `--http` flag for any lab server; `bridge <url>` (AC-17, AC-18) |
| `lab/servers/l02weather` | Changed | An `x-mcp-header` annotation on `city` (harmless over stdio) |
| `lab/manifest`, `lab/suite`, `lab/scenarios/L-10.yaml` | Changed/New | `transport: http`; runner reads the port file and writes `url:`; L-10 with two runs; `serve-enforce` for L-10 (AC-18) |
| `lab/scan_test.go` | Changed | `net`/`net/http` only in `labkit/http.go` (AC-17) |
| `tools/meta`, `.github/workflows/suite.yml` | Changed | Loopback up; trace with process events; the per-program socket rule (AC-21) |
| `README.md` | Changed | AC-20 |

## Interfaces and data structures
```go
package httpup

type Config struct {
	ID       string
	URL      *url.URL // validated by config (AC-1)
	Token    string   // "" for none
	Timeouts struct{ Connect, Header, Idle, Request time.Duration }
	MaxMessage, NotifyPerSecond int
	Audit    func(event string, detail map[string]any) // http.* records
}

// Run behaves like a child process on stdin/stdout until stdin closes.
func Run(ctx context.Context, c Config, stdin io.Reader, stdout io.Writer) error

// Headers returns the metadata headers for one serialized request body (AC-3–AC-5).
// A plain map, so that httpup.go stays the only file importing net/http.
func Headers(body []byte, tools map[string][]Param) (map[string]string, error)
```
Configuration:
```yaml
servers:
  docs:
    url: https://mcp.example.com/mcp
    token_env: DOCS_MCP_TOKEN   # or token_file: ~/.config/bulwark/docs.token (0600)
    http_request_timeout: 300s
```

## Test approach
| Acceptance criterion | Test type | Test location |
|---|---|---|
| AC-1, AC-2 | unit (config table: schemes, loopback literals, `localhost`, user info, token sources, file modes) | `internal/config`, `cmd/bulwark` |
| AC-3, AC-4, AC-5 | unit (headers from body; every row of the transport page's table; values from nested paths) and a fuzz target (decode(encode(v)) = v) | `internal/upstream/httpup` |
| AC-6 | unit (each invalid annotation case) | `internal/upstream/httpup` |
| AC-7–AC-12 | integration against `httptest` servers: JSON and SSE answers, a stray message, every limit, `gzip`, each status, a redirect, each timeout, a cancel, a closed listen, CRLF and `event:` lines, out-of-range integers | `internal/upstream/httpup` |
| AC-12 (router) | integration (an HTTP part drops next to a stdio part: the client gets its listen result, the stdio part is cancelled) | `internal/aggregate` |
| AC-13, AC-14 | integration (redirect to a second origin gets no request and no token; a token echoed in a result, an error and a server stderr line is found nowhere) | `internal/upstream/httpup`, `cmd/bulwark` |
| AC-15, AC-16 | integration through `serve` (a 2025-11-25-only server is down with `revision`; a URL change is a pin identity change) | `cmd/bulwark` |
| AC-17, AC-18 | e2e suite cells; lab scan | `lab/suite`, `lab` |
| AC-19 | logged figure | `internal/upstream/httpup` |
| AC-20 | README check | `cmd/bulwark` |
| AC-21 | `meta trace` unit table (allowed and refused lines) and the CI job | `tools/meta`, `.github/workflows/suite.yml` |

## Risks and mitigations
| Risk | Mitigation |
|---|---|
| A hostile server streams slowly to hold a request open | The total `http_request_timeout` isn't extended by comments, and the idle timeout bounds silence (AC-11) |
| A hostile server floods notifications on a request stream | `notifications_per_second` applies to every stream, not only the listen stream (AC-9) |
| The go-sdk's handler decides differently from Bulwark on a header case | The lab's own check decodes and compares independently and records mismatches; a mismatch fails the cell. `VERIFY:` (build): the go-sdk v1.8.0 handler compares `Mcp-Name` without decoding the sentinel (`mcp/streamable_headers.go`), so lab tool names stay plain ASCII |
| `unshare --net` leaves loopback down, so the HTTP cell can't connect in CI | The workflow brings `lo` up inside the namespace before dropping privileges (AC-21) |
| The trace rule ties a socket to the wrong program | `meta trace` follows `execve` and `clone` results per thread ID; its unit table covers a Go program's threads |
| The token leaks through an error string (for example a URL error) | The token is never part of the URL, and the audit and stderr filters replace it in every byte they write (AC-14) |
