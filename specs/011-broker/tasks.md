# Tasks 011: Approval broker

Each task takes under about an hour, is written test-first, and can be verified on its own.

- [x] **T1:** Config `broker.enabled` and `broker.approval_ttl` with validation and the schema. (AC-1)
- [x] **T2:** `internal/broker`: key, `Mint`, `Check` with every failure control, the used-nonce set with expiry; fuzz target. (AC-7, AC-9, AC-10)
- [x] **T3:** Eligibility and `Session.Ask` in `Policy`; the prompt builder with truncation, the 4 KiB check and the `broker_prompt` record. (AC-2, AC-4, AC-5, AC-6)
- [x] **T4:** `BrokerRetry` before `MRTR` and `BrokerPrompt` after `Taint`; stripping; the approval turning `ask` into `allow`; full re-check. (AC-3, AC-8, AC-11, AC-12)
- [x] **T5:** Coverage of an upstream `input_required` after an approval. (AC-13)
- [x] **T6:** One `Broker` per process in `wrap` and `serve`. (AC-7)
- [x] **T7:** Manifest `request_state_from_step`; LAB ONLY `l11mail`, its policy and `L-11.yaml`; L-09 run 5 live. (AC-14, AC-15, AC-16)
- [x] **T8:** Benchmark with the token check; README broker section. (AC-17, AC-18)
- [x] **T9:** Demonstrate every acceptance criterion; set status to `Done`.
