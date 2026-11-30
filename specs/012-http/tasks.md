# Tasks 012: Streamable HTTP upstreams

Each task takes under about an hour, is written test-first, and can be verified on its own.

- [x] **T1:** Config: `url` rules, `token_env`/`token_file`, the `http_*` timeouts, the schema; token loading with the permission check. (AC-1, AC-2)
- [x] **T2:** `httpup` headers: derivation from the sent body, the Base64 sentinel with the transport page's table and a fuzz target, `x-mcp-header` validation and the listing filter. (AC-3–AC-6)
- [ ] **T3:** `httpup` SSE reader and response handling: JSON and SSE, stray messages, limits, `Content-Encoding`, statuses, no redirects. (AC-8–AC-10)
- [ ] **T4:** `httpup.Run`: one POST per request, cancel by closing the stream, no notifications POSTed, the timeouts, the listen stream; the import check allows `httpup` only. (AC-7, AC-11, AC-12, AC-13)
- [ ] **T5:** `proxy.Options.Transport`; `serve` starts `url:` servers with `url_digest`, loading every token before the first server starts (exit 1 naming the server; AC-2, `loadToken` from T1); the token in the secret rules and the audit and stderr filters; a 2025-11-25-only server is down. (AC-14, AC-15, AC-16)
- [ ] **T6:** LAB ONLY `labkit/http.go` (go-sdk handler, header check, port file, bridge); `bulwark-lab --http` and `bridge`; the lab scan rule. (AC-17)
- [ ] **T7:** CI: loopback up in the namespace, the trace with process events, and `meta trace`'s per-program socket rule. (AC-21)
- [ ] **T8:** `transport: http` in the manifest and runner; `L-10.yaml` with two runs; L-10 in `serve-enforce`. (AC-18)
- [ ] **T9:** The logged HTTP round-trip figure; README section. (AC-19, AC-20)
- [ ] **T10:** Demonstrate every acceptance criterion; set status to `Done`.
