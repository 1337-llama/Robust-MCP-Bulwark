# Tasks 010: Session taint tracking

Each task takes under about an hour, is written test-first, and can be verified on its own.

- [x] **T1:** Config `labels` and validation; `internal/taint` `Set`, the segment matcher with `**`, and `Labels.For`. (AC-1, AC-2, AC-3)
- [x] **T2:** `pipeline.Taint`: pending map, growth on every response kind, the `taint` and `taint.unmatched_uri` records. (AC-2, AC-4, AC-5)
- [x] **T3:** The check: `taint:trifecta` per mode and method, placed last in the chain, MRTR retries. (AC-6, AC-7)
- [x] **T4:** `newServer` takes the shared set; `wrap` and `serve` wire it; the cross-server race test; the no-labels compatibility check. (AC-3, AC-8, AC-10)
- [x] **T5:** Policy input `session.taint` and `tool.labels`, the schema, and the example sink rule with tests. (AC-9)
- [x] **T6:** `tools list` `LABELS`, JSON `labels`, and the two warnings. (AC-11)
- [x] **T7:** Manifest `servers:` and the `read_resource` step; `bulwark-lab mux`. (AC-13)
- [x] **T8:** LAB ONLY servers `l09notes`, `l09web`, `l09mail` and `L-09.yaml`; multi-server suite cells. (AC-12, AC-13)
- [x] **T9:** Benchmark with taint; README labels section and limits. (AC-14, AC-15)
- [x] **T10:** Demonstrate every acceptance criterion; set status to `Done`.
