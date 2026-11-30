# Tasks 009: Multi-server aggregation (`bulwark serve`)

Each task takes under about an hour, is written test-first, and can be verified on its own.

- [x] **T1:** Move `wrap`'s per-server setup into `newServer` (pure refactor). Every existing test and the full suite pass unchanged. (AC-2 groundwork)
- [x] **T2:** Config: `command`, `url`, `restart_limit`; the FR-041 ID rule; `bulwark serve` refuses a bad config with exit 1. (AC-1)
- [x] **T3:** Router skeleton: start each server's `proxy.Run` over pipes, the `_gateway` audit stream with `start` and `stop`, stdin close and exit codes. (AC-3, AC-17)
- [x] **T4:** Revision check (`-32022` for `initialize` and other revisions) and the synthesized `server/discover`. (AC-4, AC-5)
- [x] **T5:** Merged `tools/list` and `prompts/list`: prefixing, configuration order, the 128-character rule, pages of 100, Bulwark cursors. (AC-6, AC-7, AC-9)
- [x] **T6:** Method table and prefix routing for `tools/call` and `prompts/get`, including the shadowing test; every other method refused. (AC-10, AC-13)
- [x] **T7:** Resource listings without renaming, URI conflicts, the Level 1 matcher, `resources/read` routing, completion routing. (AC-8, AC-11, AC-12)
- [x] **T8:** Request ID mapping, progress scoping, cancellation routing. (AC-14)
- [x] **T9:** `subscriptions/listen`: filter split by owner, acknowledgment merge, forwarding rules and `aggregate:foreign_update`, snapshot invalidation, cancel and close. (AC-15a–e)
- [x] **T10:** Down and up: discover timeout, restart backoff with an injected clock, `restart_limit`, `list_changed` to the client, listens re-opened. (AC-15f, AC-16)
- [x] **T11:** The `wrap` vs `serve` audit equivalence test. (AC-2)
- [x] **T12:** Suite condition `serve-enforce`: name rewriting, bystanders, the bystander check, the `serve` column. (AC-18)
- [x] **T13:** The NFR-004 benchmark with the router hop. (AC-19)
- [ ] **T14:** README `bulwark serve` section with a tested example config. (AC-20)
- [ ] **T15:** Demonstrate every acceptance criterion; set status to `Done`.
