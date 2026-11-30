# Tasks 014: Prompt and resource-template pinning

Each task takes under about an hour, is written test-first, and can be verified on its own.

- [ ] **T1:** Store `schema_version: 2` with the new maps and the v1 upgrade; observed listings per kind; whole-object fingerprints. (AC-1, AC-2)
- [ ] **T2:** Generalize `Pins` over the kind table with only the tool kind; spec 003's tests pass unchanged.
- [ ] **T3:** Prompt kind: listing filter, `prompts/get` refusal, view and re-check, list_changed. (AC-3–AC-5, AC-7, AC-8)
- [ ] **T4:** `internal/uritmpl`; template kind with the `resources/read` rule and both error codes. (AC-6, AC-7, AC-8)
- [ ] **T5:** `tools` CLI `--prompt` and `--resource-template`, rows and `--all`. (AC-9)
- [ ] **T6:** Replay steps; LAB ONLY `l12prompts` and `L-12.yaml`; L-12 in `serve-enforce`. (AC-10)
- [ ] **T7:** Benchmark corpus; README section. (AC-11, AC-12)
- [ ] **T8:** Demonstrate every acceptance criterion; set status to `Done`.
