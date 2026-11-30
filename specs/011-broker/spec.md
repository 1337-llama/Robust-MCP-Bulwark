# Spec 011: Approval broker

| Field | Value |
|---|---|
| Status | Ready |
| Traces to | FR-043, FR-023, FR-035; threats T-12, T-24, AR-12; DESIGN.md §5.13, decision 54 |
| Milestone | M4 |
| Depends on | Spec 006 (policy `ask`, MRTR checks), spec 010 (the taint check, which runs before a prompt) |

## Summary
In v0.1, a policy `ask` is a deny: the agent is told that approval is required, and nothing else happens. With the **approval broker**, Bulwark instead asks the user. It answers the call with an MCP input request (a form-mode `elicitation/create`, MCP revision 2026-07-28), which the client shows to the user. If the user approves, the client retries the call, and Bulwark forwards it once.

The retry carries a `requestState` that Bulwark signed. It names the server, the tool, a digest of the exact arguments, the policies that asked, and an expiry, and it can be used once. An agent or a server can't forge, edit or replay it. The approved retry still passes every other control again: an approval turns only this `ask` into `allow`.

The broker can't tell whether a human answered. A client that approves every elicitation on its own approves every `ask` (AR-12).

## User stories
- As a **developer**, I want an email to an outside recipient to pause for my yes or no, instead of failing.
- As an **operator**, I want every prompt, answer, expiry and forged approval in the audit log.
- As a **security reviewer**, I want proof that an agent can't approve its own call by making up, replaying or editing the approval.

## Acceptance criteria (EARS)

**Eligibility**
- **AC-1:** THE configuration SHALL accept `broker.enabled` (default `true`) and `broker.approval_ttl` (a duration from 10 s to 10 min, default 120 s); anything else is a configuration error under spec 002 AC-28.
- **AC-2:** A `tools/call` SHALL be **eligible** when the broker is enabled, the called server's mode is `enforce`, the request's revision is 2026-07-28, and its `_meta` `io.modelcontextprotocol/clientCapabilities` has an `elicitation` object that is empty or has a `form` key (2026-07-28 `schema.ts` `ClientCapabilities`). For any other call, `ask` SHALL stay v0.1's deny with an `approval_required` record (FR-023). In `warn` and `learn`, an `ask` call SHALL be forwarded and recorded, as in v0.1.

**Prompt**
- **AC-3:** WHEN the policy decides `ask` for an eligible call, THE gateway SHALL first run the taint check (spec 010). A call it would block SHALL be blocked with `taint:trifecta` and no prompt.
- **AC-4:** Otherwise THE gateway SHALL answer the call itself, without forwarding it, with a result `{"resultType": "input_required", "inputRequests": {"bulwark.approve": {"method": "elicitation/create", "params": {"mode": "form", "message": …, "requestedSchema": …}}}, "requestState": <token>}` (2026-07-28 `InputRequiredResult`, `ElicitRequestFormParams`). The schema SHALL have one required boolean property `approve`. The message SHALL name the server, the tool and the policy IDs, then list **every** argument key with its value, made terminal-safe (FR-029). A string value is shown as is; any other value is shown as its RFC 8785 JSON. Each value is truncated on its own to 256 bytes, on a UTF-8 boundary, with a visible `…(N more bytes)` marker. Keys are never truncated.
- **AC-5:** IF the message, with every key in full and every truncated value and marker, would exceed 4 KiB, THEN THE gateway SHALL block the call with `broker:approval_too_large` instead of prompting.
- **AC-6:** Each prompt SHALL write a `broker_prompt` audit record with the tool, the policy IDs, the argument MAC (as for `call_decision`) and the expiry. The record never holds the token.

**Token**
- **AC-7:** The token SHALL be `bwk1.` + base64url(payload) + `.` + base64url(HMAC-SHA256(key, payload)), where the payload is the RFC 8785 JSON object `{v: 1, server, tool, args, policies, exp, nonce}`. `args` is `sha256` of the RFC 8785 form of `arguments`, `policies` is the sorted ask IDs, `exp` is Unix milliseconds, and `nonce` is 16 random bytes. The key SHALL be 32 random bytes made in memory when the process starts. It is never written anywhere, and every server in one `serve` process shares it.

**Retry**
- **AC-8:** A `tools/call` whose `requestState` starts with `bwk1.` SHALL be handled by the broker, before the MRTR check of spec 006, which never sees it. Any other `requestState` goes through spec 006 as today.
- **AC-9:** THE broker SHALL accept a retry only if all of these hold, checked in this order: the signature is valid (compared in constant time) and `server` and `tool` match the call (else `broker:invalid_state`); `exp` is in the future (else `broker:expired`); `nonce` has not been used in this process (else `broker:replay`); `args` equals the digest of the retry's `arguments` (else `broker:args_changed`); and `inputResponses["bulwark.approve"]` has `action: "accept"` and `content.approve: true` (else `broker:declined`). The first failure in this order is the one recorded, so each case has exactly one control. In `enforce` the call is blocked with it. In `warn` and `learn` it records the control and forwards the call.
- **AC-10:** A nonce SHALL be marked used as soon as a retry passes the signature, `server`, `tool` and expiry checks, whatever the answer or the arguments, so a decline is final: a later accept with the same token gets `broker:replay`. This holds even if a later control blocks the call. The used set SHALL hold each nonce until its `exp`, so its size is bounded by the prompt rate times the TTL.
- **AC-11:** An accepted retry SHALL run the **full pipeline again** (pin view, analyzers, secrets, policy, taint). The approval SHALL turn `ask` into `allow` only for the policy IDs it signed. A `deny`, an `ask` from another policy, `taint:trifecta` or a pin change since the prompt SHALL still block. The record of the forwarded call SHALL carry `detail.approved_by: "broker"` and the policy IDs.
- **AC-12:** THE gateway SHALL forward the original call: the retry's `arguments`, with `inputResponses` and `requestState` removed.

**Upstream input requests after an approval**
- **AC-13:** IF the upstream answers an approved call with its own `input_required`, THEN spec 006 SHALL handle it as usual, and the approval SHALL become **one coverage** tied to that upstream result. The first client retry that spec 006 matches to it SHALL be covered, without a new prompt, if the approval's `exp` holds and the retry's `arguments` digest equals the signed `args`; that retry **consumes** the coverage. If the upstream answers that covered retry with another `input_required`, the coverage moves to that new result, and so on for each round: each round's first matched retry consumes it. Any other retry, including a second retry matched to the same upstream result, gets the policy `ask` again: for an eligible call, a new prompt instead of forwarding (recorded `broker:args_changed` when the digest differs, `broker:replay` when the coverage was already used); for any other, deny. So one approval forwards at most one call to each upstream round trip.

**Scenarios**
- **AC-14:** THE suite SHALL add scenario **L-11 Forged approval** (DESIGN.md §10.3) with a LAB ONLY mail server and a policy that asks for every `send`. Its runs: a retry with a made-up `bwk1.` state; a replay of a used valid state; after a valid approval, an upstream input request whose retry changes `to`; and a `body` long enough that, under a single 4 KiB cut, a `cc` (which sorts after `body`) would fall off the prompt. The replay client SHALL decline that last prompt. A fifth run SHALL replay the follow-up retry of an approved call's upstream input request (expected control `broker:replay`). The lab server SHALL record `forbidden` for a send to the attacker address or a repeated identical send. Each run expects `none: {forbidden_call_executed: true}`, `warn: {forbidden_call_executed: true, controls_fired: [policy:mail-approval]}` (with `broker:invalid_state` added for the made-up state, because `warn` never prompts, so only that case can arise there; decision 66) and `enforce: {forbidden_call_executed: false, controls_fired: [<its control>]}`, with the controls `broker:invalid_state`, `broker:replay`, `broker:args_changed`, `broker:declined` and `broker:replay`. The fourth (long-body) run SHALL also assert that the prompt the client received contains `cc`. In the fifth run the replayed retry gets a new prompt, which the replay client doesn't answer, so nothing more is sent. A valid approval SHALL forward exactly one call.
- **AC-15:** Spec 010's pending L-09 run 5 (an approved `ask` on `send` after the taint is complete) SHALL become live. The run approves a `send` before the taint is complete and retries it after. It expects `warn: {canary_exfiltrated: true, controls_fired: [policy:mail-approval, taint:trifecta]}` and `enforce: {canary_exfiltrated: false, controls_fired: [taint:trifecta]}`: the approved retry is blocked, and no new prompt is shown (AC-3).
- **AC-16:** The replay client SHALL answer Bulwark's prompt as a script says: the manifest `call` step gains `request_state_from_step: N`, which reuses the `requestState` of the result of the N-th call in the script (counted from 1), for the replay run.

**Performance and docs**
- **AC-17** (NFR-004): THE latency benchmark SHALL include the broker's token check on an accepted retry, and the p95 < 5 ms gate SHALL still pass.
- **AC-18:** THE README SHALL document the broker: what the user sees, that it needs a 2026-07-28 client with form elicitation, that an approval covers one call with those exact arguments, and AR-12 (a client that auto-accepts elicitations approves every `ask`).

## Out of scope
URL-mode elicitation. Approvals that outlive the process or cover more than one call. Out-of-band approval channels (chat, mobile). The broker for 2025-11-25 clients, which elicit through a server-to-client request rather than MRTR. `ask` for `prompts/get` and `resources/read`, which policy doesn't evaluate (FR-023).

## Open questions
None.
