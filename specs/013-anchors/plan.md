# Plan 013: Audit anchors

## Approach
Everything lives in `internal/audit` and the `audit` subcommands of `cmd/bulwark`. Nothing in the running gateway changes.

- **`audit.Head(r)`** reads a file the way `Verify` does and returns the record count and the last record's hash, counting only complete, newline-terminated lines (AC-2). `Verify` gets the same rule for a trailing partial line, so the two commands always agree on `N`.
- **`audit.Anchor`** is the four-field line of AC-1, marshalled with `internal/canon` (RFC 8785), and parsed strictly (AC-4): unknown or missing fields are errors.
- **`audit.Check(r, a)`** walks the chain up to record `a.Records`, recomputing each hash, and returns `ok`, `truncated(n)` or `mismatch` (AC-5). It reuses `Verify`'s per-record checks, so a file whose chain breaks before the anchored record is reported `TRUNCATED` with the number of valid records.
- **`checkpoint`** lists files with the existing `auditFiles`, syncs each, calls `Head`, and prints lines (AC-1–AC-3).
- **`verify --anchor`** parses the whole anchor file first (exit 2 on any bad line), then prints the anchor results, then the usual chain results with `(not anchored)` where it applies, then the AC-7 note (AC-4–AC-7). Files are opened as `<state dir>/audit/<server_id>/<file>`; the server directory and the file are each checked with `Lstat` and the file is opened with `O_NOFOLLOW` where the OS has it (AC-8).

```mermaid
sequenceDiagram
  participant O as Operator
  participant B as bulwark audit
  participant S as state dir
  participant X as Outside store
  O->>B: checkpoint
  B->>S: fsync, read heads
  B-->>O: anchor lines
  O->>X: store anchor lines
  Note over S: later: truncation, rewrite, deletion
  O->>B: verify --anchor anchors.jsonl
  B->>S: check each anchored record
  B-->>O: TRUNCATED / MISMATCH / MISSING, exit 3
```

### Alternatives considered
| Option | Why not |
|---|---|
| Signed checkpoints (AR-6 and T-09's original wording) | A key on the same machine can be used by whoever can rewrite the log, so a signature adds nothing that storing the anchor elsewhere doesn't. DESIGN.md §5.15 already chose unsigned anchors; AR-6 and T-09 are updated to match |
| Bulwark writes anchors itself, to a second local file | The same user that can rewrite the log can rewrite that file. The value comes from the operator moving the anchor out of reach |
| Anchor the whole directory with one hash | A single new record anywhere would invalidate it, so every checkpoint would be stale at once. Per-file anchors stay valid as files grow |
| Store all hashes (a Merkle tree) for proofs about any record | More format and code for a v0.2 "Should"; record `N`'s hash already commits to records 1…N through the chain |

## Modules and files
| Path | New/Changed | Responsibility |
|---|---|---|
| `internal/audit/anchor.go` | New | `Anchor`, `ParseAnchors`, `Head`, `Check` (AC-1, AC-2, AC-4, AC-5) |
| `internal/audit/audit.go` | Changed | `Verify` ignores a final partial line (AC-2) |
| `cmd/bulwark/main.go` | Changed | `audit checkpoint`, `audit verify --anchor`, usage text (AC-1–AC-8) |
| `lab/suite/anchor_test.go` | New | LAB ONLY L-13 cells added to the results (AC-9) |
| `tools/ci-summary` | Changed | `—` for a missing `warn` cell |
| `README.md` | Changed | AC-10 |

## Interfaces and data structures
```go
package audit

type Anchor struct {
	At      string `json:"at"`
	Head    string `json:"head"`
	Records int    `json:"records"`
	Stream  string `json:"stream"` // "<server_id>/<file name>"
}

func Head(r io.Reader) (records int, head string, err error)    // err: *ErrBroken or empty
func ParseAnchors(r io.Reader) ([]Anchor, error)                 // error names the line
func Check(r io.Reader, a Anchor) (status string, valid int)     // "ok", "truncated", "mismatch"
```

## Test approach
| Acceptance criterion | Test type | Test location |
|---|---|---|
| AC-1, AC-2 | unit (`Head` with a partial last line; canonical JSON) and CLI (output lines, `--server-id`) | `internal/audit`, `cmd/bulwark` |
| AC-3 | CLI (a broken file: no line, stderr, exit 3; no files: exit 1) | `cmd/bulwark` |
| AC-4 | unit table of bad anchor lines (fields, stream paths with `..` or `/`, server IDs, hashes) and a fuzz target for `ParseAnchors` | `internal/audit` |
| AC-5, AC-6 | unit (`Check` for each status, including a chain that breaks before the anchor) and CLI (output and exit codes; two anchors for one file; `(not anchored)`) | `internal/audit`, `cmd/bulwark` |
| AC-7, AC-8 | CLI (the note; terminal-safe output; a symbolic link in place of an anchored file is not followed) | `cmd/bulwark` |
| AC-9 | e2e suite cells | `lab/suite` |
| AC-10 | README check | `cmd/bulwark` |

## Risks and mitigations
| Risk | Mitigation |
|---|---|
| An operator keeps anchors in the state directory, where they protect nothing | The README and the `checkpoint` help text say where to keep them; AC-7's note repeats the limit on every run |
| A checkpoint taken while a record is being written anchors half a line | Only newline-terminated lines count (AC-2), and `Verify` uses the same rule |
| A crash after a checkpoint loses anchored records, causing a false `TRUNCATED` | The checkpoint syncs each file before reading it (AC-2) |
| An anchor file is used to read files outside the state directory | Stream names are validated before any file is opened, and links aren't followed (AC-4, AC-8) |
