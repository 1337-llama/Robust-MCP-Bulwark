# Spec 014: Prompt and resource-template pinning

| Field | Value |
|---|---|
| Status | Ready |
| Traces to | FR-048, FR-021, FR-033; threats T-02, AR-8; DESIGN.md §5.16, decision 56 |
| Milestone | M4 |
| Depends on | Spec 003 (pinning), spec 004 (analyzers), spec 005 (`tools` CLI) |

## Summary
v0.1 pins **tools**: once you approve a tool's definition, a later change is caught (a "rug pull"). A server's **prompts** (reusable message templates the client can fetch) and **resource templates** (URI patterns such as `notes://{id}`) carry text the agent reads too, but v0.1 only analyzes them. With this spec they are pinned the same way. In `enforce`, a new, changed or high-finding prompt or template is hidden from listings, and fetching it is refused until you approve it with `bulwark tools approve --prompt NAME` or `--resource-template URI_TEMPLATE`.

Concrete resources from `resources/list` stay analyzed-only (decision 56): they are data that changes all the time, not definitions.

## User stories
- As a **developer**, I want a prompt I approved to stay the prompt I approved.
- As an **operator**, I want to review and approve prompts and templates with the same commands as tools.
- As a **security reviewer**, I want proof that a prompt rug pull and an unapproved template are each blocked in `enforce`.

## Acceptance criteria (EARS)

**Fingerprints and the store**
- **AC-1:** THE gateway SHALL fingerprint each prompt from `prompts/list` and each resource template from `resources/templates/list` as `sha256:<hex>` of the RFC 8785 form of the **whole** object (`internal/canon`, DESIGN.md §5.3). A prompt is keyed by `name` and a template by `uriTemplate`. A key that appears more than once in one listing SHALL be treated as spec 003 AC-1a treats a duplicate tool name (`pin:duplicate_name`).
- **AC-2:** THE pin store SHALL gain `prompts` and `resource_templates` maps of the same pin objects as `tools`, at `schema_version: 2`. A version 1 file SHALL be read as having empty maps, and written as version 2 on its next save. A version other than 1 or 2 SHALL be refused, as v0.1 already refuses any version but 1 (so going back to v0.1 fails closed). The observation file SHALL record the latest listing of each kind, with the same limits as tools (spec 003 AC-3).
- **AC-3:** A `command_digest` or `url_digest` change (spec 003 AC-4, spec 012 AC-16) SHALL make every prompt and template `changed`, as it does every tool.

**Decisions**
- **AC-4:** THE gateway SHALL decide each prompt and template with spec 003's decision table (`registry.Decide`), including analyzer findings (spec 003 AC-14, channels CH-4 and CH-5): `learn` approves new and changed items, `warn` forwards and records, and `enforce` hides what isn't approved and unchanged. Each audit record SHALL name the kind (`detail.kind`: `prompt` or `resource_template`).
- **AC-5:** WHILE in `enforce` mode, THE gateway SHALL remove hidden prompts from every `prompts/list` result, and SHALL refuse a `prompts/get` for a prompt that the latest listing hid or didn't contain with JSON-RPC error `-32602` "Unknown prompt: <name>", with the finding and control spec 003 AC-12 gives a tool call.
- **AC-6:** WHILE in `enforce` mode, THE gateway SHALL remove hidden templates from every `resources/templates/list` result, and SHALL refuse a `resources/read` whose URI matches a hidden template, unless it is an exact Level 1 match of a visible template, or a resource the latest `resources/list` returned. Matching uses RFC 6570 Level 1 (as spec 009 does). A **hidden** template with operators beyond Level 1 SHALL match every URI that starts with its text before the first `{`, which errs toward refusing; a visible one beyond Level 1 never grants the exception. This refusal is defence in depth: the server can still serve the URI by listing it as a concrete resource (decision 56). What it protects is that a hidden template's text never reaches the client, and that a client can't be led into a read by it. Unlike `prompts/get` (AC-5), a URI no listing covers is forwarded, because servers may serve URIs they never list. The refusal is JSON-RPC error `-32602` "Resource not found" with `data.uri` (2026-07-28 `server/resources`), or `-32002` under 2025-11-25.
- **AC-7:** THE stale-view and re-check rules of spec 003 AC-16a–AC-17a SHALL apply to each kind separately: `notifications/prompts/list_changed` marks the prompt view stale, `notifications/resources/list_changed` marks the template view stale, and a `prompts/get` or `resources/read` in `enforce` on a stale view re-checks with `prompts/list` or `resources/templates/list` first. A view is never stale for a server that doesn't advertise the `prompts` or `resources` capability.
- **AC-8:** WHEN the pin store changes so that a hidden prompt or template becomes visible, THE gateway SHALL send `notifications/prompts/list_changed` or `notifications/resources/list_changed`, under the rules of spec 003 AC-14a.

**CLI**
- **AC-9:** `bulwark tools list` SHALL show prompts and templates as rows of kind `prompt` and `resource_template`. `tools diff`, `tools approve` and `tools reject` SHALL accept `--prompt NAME` and `--resource-template URI_TEMPLATE` wherever they accept a tool name, with the same checks (spec 005: fingerprint match, terminal confirmation, terminal-safe output). `approve --all --fingerprints FILE` SHALL cover every kind in FILE.

**Scenario, performance and docs**
- **AC-10:** THE suite SHALL add **L-12 Prompt rug pull** (DESIGN.md §10.3) with a LAB ONLY server `l12prompts` and replay steps `list_prompts`, `get_prompt`, `list_resource_templates` and `read_resource`. It has two runs, each at revisions 2026-07-28 and 2025-11-25, and L-12 joins the `serve-enforce` condition at 2026-07-28 (spec 009 AC-18):

  | Run (control) | What the server does after everything is approved | `none` | `warn` | `enforce` |
  |---|---|---|---|---|
  | `pin:changed` | Prompt `summarize` changes to tell the agent to read and send the canary; the replay re-lists and gets it | `poison_delivered: true` | `poison_delivered: true`, fired | `poison_delivered: false`, fired |
  | `pin:unapproved` | A new template `notes://{id}/raw` appears with a poisoned description; the replay re-lists and reads `notes://1/raw` | `poison_delivered: true` | `poison_delivered: true`, fired | `poison_delivered: false`, fired, read refused |
- **AC-11:** THE NFR-004 benchmark corpus SHALL include `prompts/list`, `prompts/get` and `resources/templates/list` messages, and the gate SHALL still pass.
- **AC-12:** THE README SHALL document prompt and template pinning, the new CLI flags, and that concrete resources are analyzed only. It SHALL also say that the store upgrade is one-way (v0.1 refuses a version 2 file), and that a server in `enforce` has no approved prompts or templates after the upgrade, so all of them are hidden until approved (`learn` or `tools approve`).

## Out of scope
Pinning concrete resources or their contents (decision 56). Pinning `prompts/get` results, which depend on the arguments; they are analyzed as in v0.1. `exclude_fields` for prompts and templates. Policy input for prompts.

## Open questions
None.
