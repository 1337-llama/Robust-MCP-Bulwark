# Contributing to MCP Bulwark

Thanks for your interest. This project is **design-first and spec-driven**. Code is written only against approved specs. See [docs/WORKFLOW.md](docs/WORKFLOW.md).

## Ways to contribute
- **Bugs:** open an issue with the version (`bulwark version`), the command, and what you expected.
- **Design feedback:** open a *Design feedback* issue that references a section of [DESIGN.md](DESIGN.md) (for example "§7.4 T-03").
- **Attack scenarios:** propose a new lab scenario with the *Lab scenario proposal* issue template. Only publicly known techniques, please.
- **Prior art:** point out tools or research the [IDEA.md](IDEA.md) prior-art table is missing.

## Pull requests
- Every code PR must trace to a spec in `specs/` and to requirement IDs (`FR-…`, `NFR-…`).
- Design changes go through a PR to `DESIGN.md`. Significant decisions need an ADR in `docs/adr/`.
- Write the tests first. A PR that changes behavior updates the docs in the same PR.
- Keep PRs small and focused, one spec task or a few related ones.

## Ground rules
- **No real secrets, personal data, or real customer data** in code, tests, fixtures, or issues. Use `example.com`, RFC 5737 IPs, and canary values.
- **Lab content must be harmless:** `LAB ONLY` banner, canary secrets, local sink only, no external network calls.
- **Security issues** go through [SECURITY.md](SECURITY.md), never public issues.
- Signed commits are encouraged.
- Everyone follows the [Code of Conduct](CODE_OF_CONDUCT.md).

## License
By contributing, you agree that your contributions are licensed under the [Apache License 2.0](LICENSE).

## Tuning analyzer rules (spec 004 AC-17, AC-20)
- Write and tune `internal/analyzers/rules.yaml` against the **tuning half** of the corpora only: servers with `sha256(server)[0] & 1 == 0`. The local corpus report lists that half's misses in `tuning_missed`. Never read held-out items to write a rule. CI reports only the held-out half.
- Never change a lab `payload.txt` and `rules.yaml` in the same PR (the `meta frozen` check). Payloads are frozen public examples, not targets.
- If a change moves any held-out count in the wrong direction, CI fails. Change `testdata/corpora/baseline.json` only with a `baseline-change: <reason>` line in the PR body or a commit message.
- To run the tests as CI does: `go test -skip '^(TestLatencyGate|TestHTTPRoundTrip)$' ./...`, then the latency gate on its own, so nothing else shares its CPU: `go test -count=1 -run '^TestLatencyGate$' ./internal/pipeline`, and the HTTP round-trip figure: `go test -count=1 -run '^TestHTTPRoundTrip$' -v ./internal/upstream/httpup`.
- To run the corpus locally: `go run ./tools/corpus download && go run ./tools/corpus mcptox -src testdata/corpora/.cache/download && BULWARK_CORPUS=1 go test -run TestCorpus ./internal/analyzers`.
