# Plan 014: Prompt and resource-template pinning

## Approach
Tools, prompts and templates go through one code path. The `Pins` interceptor (spec 003) is generalized over a small **kind** table. Its per-listing state (the view, the hidden map, the duplicates, the latest definitions) becomes one value per kind. The decision table (`registry.Decide`), the store lock, the observation file and the re-check logic don't change.

| Kind | Listing method, array | Key | Guarded request | Stale on | Capability |
|---|---|---|---|---|---|
| `tool` | `tools/list`, `tools` | `name` | `tools/call` (`params.name`) | `notifications/tools/list_changed` | `tools` |
| `prompt` | `prompts/list`, `prompts` | `name` | `prompts/get` (`params.name`) | `notifications/prompts/list_changed` | `prompts` |
| `resource_template` | `resources/templates/list`, `resourceTemplates` | `uriTemplate` | `resources/read` (`params.uri`, AC-6) | `notifications/resources/list_changed` | `resources` |

`resources/read` is the one guarded request that isn't keyed by name. Its check (AC-6) takes the URI and looks at three things: the visible templates, the hidden templates, and the URIs from the latest `resources/list`. Hidden templates are matched with spec 009's Level 1 matcher, moved to a shared `internal/uritmpl` package. A hidden template beyond Level 1 falls back to a prefix match. For routing, a template that can't be read must match nothing; for refusing, it must match broadly. The visible-template exception takes exact Level 1 matches only, so the fallback can never widen what is allowed.

```mermaid
flowchart LR
  L[listing result] --> K{kind table}
  K --> F[fingerprint whole object]
  F --> D[registry.Decide]
  D -->|enforce: hide| H[hidden map per kind]
  G[prompts/get or resources/read] --> S{view stale?}
  S -->|yes| R[re-check listing]
  S -->|no| H
  R --> H
  H -->|hidden| B[refuse -32602 / -32002]
  H -->|visible| U[forward]
```

### Alternatives considered
| Option | Why not |
|---|---|
| Separate `PromptPins` and `TemplatePins` interceptors | Three copies of the listing, view and re-check logic, which spec 003's review found subtle (pagination, duplicates, rate limits); one generalized path keeps a single set of tests |
| Pin concrete resources too | Decision 56: they change as data changes, so every update would be a `pin:changed` prompt. Their contents stay analyzed |
| Refuse every `resources/read` whose URI no visible template or listed resource covers | Breaks servers that serve URIs they never list, which 2026-07-28 allows. Only URIs a hidden template claims are refused |
| Key templates by `name` | `name` is a display field that need not be unique; the URI template is what a read is matched against |
| A new store file per kind | One file per server keeps spec 003's lock, atomic write and identity check (AC-16a) as they are |

## Modules and files
| Path | New/Changed | Responsibility |
|---|---|---|
| `internal/registry/store.go`, `observed.go` | Changed | `schema_version: 2`, `prompts` and `resource_templates` maps, v1 upgrade, per-kind observed listings (AC-2) |
| `internal/registry/fingerprint.go` | Changed | `Item(v)` for a whole-object fingerprint (AC-1) |
| `internal/uritmpl` | New | Level 1 matcher moved from `internal/aggregate`; `Prefix` fallback (AC-6) |
| `internal/aggregate/uri.go` | Changed | Use `internal/uritmpl` |
| `internal/pipeline/pin.go` | Changed | The kind table; per-kind views, hidden maps and re-checks; the `resources/read` rule; list_changed per kind (AC-3–AC-8) |
| `cmd/bulwark/tools.go`, `main.go` | Changed | `--prompt`, `--resource-template`, rows of the new kinds, `--all` over every kind (AC-9) |
| `lab/servers/l12prompts`, `lab/scenarios/L-12.yaml` | New | LAB ONLY server and scenario (AC-10) |
| `lab/manifest`, `lab/replay` | Changed | Steps `list_prompts`, `get_prompt`, `list_resource_templates`, `read_resource` (AC-10) |
| `internal/pipeline/testdata`, `bench_test.go` | Changed | Corpus messages of the new kinds (AC-11) |
| `README.md` | Changed | AC-12 |

## Interfaces and data structures
```go
package pipeline

type kind struct {
	name       string // "tool", "prompt", "resource_template" (detail.kind)
	list       string // listing method
	array, key string // result array and the key field of each item
	guarded    string // the request it guards
	changed    string // the list_changed notification that marks the view stale
	capability string
}

// per-kind state inside Pins
type kindState struct {
	view   view
	hidden map[string]string        // key -> "" if visible, else the control
	defs   map[string]*jsonrpc.Value
	seen, dup map[string]bool
	fresh  bool
}
```
Pin store (`schema_version: 2`):
```json
{"schema_version": 2, "server_id": "notes", "command_digest": "sha256:…",
 "metadata": {…}, "tools": {…},
 "prompts": {"summarize": {"fingerprint": "sha256:…", "status": "approved", …}},
 "resource_templates": {"notes://{id}": {"fingerprint": "sha256:…", "status": "approved", …}}}
```

## Test approach
| Acceptance criterion | Test type | Test location |
|---|---|---|
| AC-1 | unit (whole-object fingerprints; duplicate keys) | `internal/registry` |
| AC-2 | unit (v1 read and upgraded; v2 round trip; v3 refused; observed limits per kind) | `internal/registry` |
| AC-3, AC-4 | table test over kind × mode × state, reusing spec 003's table | `internal/pipeline/pin_test.go` |
| AC-5, AC-6 | integration (hidden, unknown and visible prompts; a URI that matches a hidden template only, a visible one too, a listed resource; a Level 2 hidden template; both revisions' error codes) | `internal/pipeline/pin_test.go` |
| AC-7, AC-8 | integration (each kind's view goes stale only on its own notification; no re-check without the capability; approval sends the right list_changed) | `internal/pipeline/view_test.go` |
| AC-9 | CLI (list, diff, approve, reject per kind; `--all` with a mixed fingerprints file) | `cmd/bulwark/tools_test.go` |
| AC-10 | e2e suite cells | `lab/suite` |
| AC-11 | benchmark gate | `internal/pipeline/bench_test.go` |
| AC-12 | README check | `cmd/bulwark` |

## Risks and mitigations
| Risk | Mitigation |
|---|---|
| Generalizing `Pins` breaks tool pinning | Spec 003's tests run unchanged against the tool kind before the new kinds are added (T2 comes first) |
| A server lists a concrete resource with a hidden template's URI to get it read | That read is allowed by design (decision 56): concrete resources are analyzed only. The hidden template's description still never reaches the client |
| Going back to v0.1 after a v2 save | v0.1 refuses `schema_version: 2`, which fails closed in `enforce` and is recorded in `warn` (spec 003's store error rule); the README says the upgrade is one-way (AC-12) |
| After the upgrade, `enforce` hides every prompt and template, because none is approved yet | Intended (fail closed), and stated in the README with the fix: one `learn` run or `tools approve` (AC-12) |
| A server changes its templates without any notification | `notifications/resources/list_changed` is the only template change signal in 2026-07-28 and 2025-11-25 (the resources pages define no other); the 2026-07-28 page describes it for "the list of available resources". Bulwark treats it as marking the template view stale too, which at worst adds a re-check, and the age-based staleness of spec 003 AC-16a covers a server that sends nothing |
