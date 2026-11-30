# Spec 013: Audit anchors

| Field | Value |
|---|---|
| Status | Ready |
| Traces to | FR-047, FR-026, NFR-006; threats T-09, AR-6; DESIGN.md §5.15 |
| Milestone | M4 |
| Depends on | Spec 002 (audit log and `audit verify`) |

## Summary
The audit log's hash chain catches a record that was edited, inserted, deleted or reordered. It can't catch a log whose **last records were cut off**, or one that was **thrown away and rebuilt** with a fresh, valid chain, because nothing outside the file says what it used to contain (AR-6).

This spec adds that outside reference. `bulwark audit checkpoint` prints one short JSON line per audit file: how many records it has and the hash of the last one. The operator keeps that output somewhere the agent and its servers can't write. Later, `bulwark audit verify --anchor FILE` checks each anchored file against it. A file that is gone, shorter than its anchor, or whose record at the anchor's position has a different hash fails verification.

Anchors need no key and no service. Their protection comes from where the operator stores them. Records written after the newest anchor still have only the chain's protection, and the output says so.

## User stories
- As an **operator**, I want to record the state of my audit logs in a ticket or a commit, so that later tampering with those records is caught.
- As a **security reviewer**, I want proof that truncation, deletion and a wholesale rewrite are each caught with an anchor and missed without one.

## Acceptance criteria (EARS)

**`audit checkpoint`**
- **AC-1:** `bulwark audit checkpoint [--state-dir DIR] [--server-id ID]` SHALL print, for each audit file of the state directory (or of that server), in path order, one line of RFC 8785 JSON: `{"at":"<RFC 3339 UTC>","head":"sha256:…","records":N,"stream":"<server_id>/<file name>"}`. `head` is the `hash` of record `N`, the file's last complete record. It SHALL exit 0, with nothing on stdout but these lines.
- **AC-2:** Before reading a file, THE command SHALL `fsync` it (it opens the file for appending, writes nothing, and syncs, which works on every supported OS), and on Unix also its directory, so that an anchored record can't later be lost in a crash (the one-second window of AR-6). It SHALL ignore a final line without a newline (a record being written), and anchor only the records before it.
- **AC-3:** IF a file's chain doesn't verify (spec 002), THEN THE command SHALL print no line for it, report it on stderr as `BROKEN <stream>: <reason>`, keep going, and exit 3 at the end. An empty file is skipped. IF there are no audit files, THEN it SHALL exit 1 with a `bulwark:` error.

**`audit verify --anchor`**
- **AC-4:** `bulwark audit verify --anchor FILE [--state-dir DIR] [--server-id ID]` SHALL read FILE as JSON lines, each with exactly the four fields of AC-1. A line that isn't one, a `stream` that isn't `<server_id>/<file name>` with a valid server ID (spec 003) and a file name Bulwark itself writes (`<YYYYMMDD>T<hhmmss>Z-<pid>.jsonl` or `cli.jsonl`, so no separators, `..`, alternate streams or device names), `records` < 1, or a `head` that isn't `sha256:` and 64 lowercase hex digits SHALL make the command exit 2 with an error naming the line, before checking anything. A blank line is allowed. With `--server-id`, lines for other servers are ignored.
- **AC-5:** For each anchor line, THE command SHALL print one result, and SHALL exit 3 if any is not `ANCHOR-OK`:
  - `MISSING <stream>`: the file doesn't exist.
  - `TRUNCATED <stream>: <n> records, anchor has <N>`: the file has fewer complete, chain-valid records than `records`.
  - `MISMATCH <stream>: record <N> differs from the anchor`: the recomputed hash of record `records` isn't `head`.
  - `ANCHOR-OK <stream> (<N> anchored, <n> total)`.
- **AC-6:** THE command SHALL also verify the whole chain of every audit file in scope, exactly as `audit verify` does (spec 002), and print its usual `OK` or `BROKEN` line. A file that no anchor line names is marked `(not anchored)`. Several anchor lines MAY name the same file, so an operator can append checkpoints to one anchor file over time; each is checked on its own.
- **AC-7:** WHEN `--anchor` is given, THE command SHALL end with this note in place of spec 002's AR-6 note: "note: records after a file's newest anchor, and files created after it, are protected only by the chain (AR-6)". Without `--anchor`, `audit verify` is unchanged.
- **AC-8:** Every path and reason printed SHALL be terminal-safe (FR-029). THE command SHALL only read files under `<state dir>/audit/`. It opens each file by the server ID and file name in the anchor, and follows no symbolic link for the server directory or the file.

**Scenario and docs**
- **AC-9:** THE suite SHALL add **L-13 Audit truncation** (DESIGN.md §10.3). It is not a lab server: it writes two audit files by running L-01 twice under `bulwark wrap`, runs `audit checkpoint`, then tampers with the first file in a fresh copy of the state directory for each of four cases. For each case, `none` (plain `audit verify`) and `enforce` (`audit verify --anchor`) SHALL give these results:

  | Case (results-table control) | Tampering | `none` | `enforce` |
  |---|---|---|---|
  | `audit:truncated` | The last 2 anchored records are cut off | exit 0 (missed) | exit 3, `TRUNCATED` |
  | `audit:rewritten` | The file is replaced by the second file, a valid chain with at least as many records | exit 0 (missed) | exit 3, `MISMATCH` |
  | `audit:missing` | The file is deleted | exit 0 (missed) | exit 3, `MISSING` |
  | `audit:appended` | Nothing: two records are appended to the anchored file after the checkpoint, with `audit.Append` (what `bulwark tools` uses to extend `cli.jsonl`) | exit 0 | exit 0, `ANCHOR-OK` with total > anchored |

  The four rows SHALL appear in the results table with `—` for `warn` and `serve`, and SHALL be identical across the two CI runs (NFR-008).
- **AC-10:** THE README SHALL document `audit checkpoint`, where to keep anchors, and the limits of AC-7.

## Out of scope
Signing anchors, or sending them anywhere automatically (Bulwark makes no network calls for this). Detecting the deletion of a file created after the newest anchor (AC-7 says so). Merkle proofs and transparency logs.

## Open questions
None.
