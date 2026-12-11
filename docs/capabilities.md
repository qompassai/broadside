# Capability doc — broadside

- **Server:** broadside 0.2.0 (`ai.qompass/broadside`)
- **Implementation:** rmcp
- **Protocol era:** 2026-07-28
- **Transport:** stdio
- **Surface of record:**
  - The installed server at `/opt/broadside/bin/broadside-mcp` (invocation from `/opt/broadside/specs/server.json` + `agent-card.json`), probed live 2026-12-11
  - The installed build's source: commit `9516f70` on branch `pax/broadside-apps-20261209` ("broadside 0.2.0: MCP Apps receipt-log surface")
  - **Divergence, stated plainly:** this repo's `main` (97b0a81) is version 1.0.0 and does **not** contain the installed build's source — `main`'s `src/server.rs` has no `src/app.rs`, no UI extension, and only two resources. Where live and `main` disagree, this doc follows the live installed server and names the divergence (§6 gap 3).
- **Evidence rule:** every claim below traces to the live probe (2026-12-11; discover/list calls only — no tool was invoked) or to source named by file — never to memory.
- **Scope:** this doc is descriptive and prescriptive only; it changes no code.

---

## Format spec — the fixed section set for every fleet capability doc

- Every fleet MCP server carries one capability doc in its repo's docs, following this exact section set, in this order:
  - **0. Header**
    - Server name, version, registry name, implementation, protocol era, transport
    - The surface of record (installed binary / card / specs) and the date of the probe the doc rests on
    - Example:
    ```markdown
    # Capability doc — broadside

    - **Server:** broadside 0.2.0 (`ai.qompass/broadside`)
    - **Implementation:** rmcp
    - **Protocol era:** 2026-07-28
    - **Transport:** stdio
    - **Surface of record:** the installed server at `/opt/broadside/bin/broadside-mcp` (probe date 2026-12-11)
    ```
  - **1. Instructions**
    - The server's `instructions` string, drafted to the surveyed pattern (see the fleet instructions survey)
    - First line ≤ 250 chars carrying the key rule (some clients show only the first 250 chars of a deferred server's first line)
    - Call rules paired with skip rules
    - Failure behaviour stated
    - Total ≤ 2,048 chars (the known client truncation ceiling)
    - The doc prints the string verbatim and its two counts
    - Example (excerpt — the string as entered, first and last lines shown):
    ```json
    "instructions": "Deploy qompass.ai only through broadside's receipted pipeline: build, then verify, then deploy exactly one dist hash with confirm: true on the deploy call itself — never ship a hash that lacks a passing verify receipt for that identical hash.\n…\nRead every result by its gates and result field — pass, fail, refused, drift, alert. A refused deploy names the failed gate (confirmation, verify_receipt, dist_identity, transfer, readback); a refusal is the gate working, not an error to route around, and a failed read-back is a failed deploy."
    ```
  - **2. Capability declarations**
    - Field by field, alphabetical (completions, experimental, extensions, logging, prompts, resources, tools)
    - Current declaration (from a live discover/probe or the code)
    - Recommended declaration
    - The behaviour that backs it — or why it stays undeclared
    - No recommended declaration without the behaviour that backs it
    - Example (one field, entered as broadside enters it):
    ```json
    "resources": {}
    ```
    - Example (the field's doc entry):
    ```markdown
    - **Current:** declared `{}`
    - **Recommended:** keep `{}`
    - **Why:** `resources/list` returns three resources and `read_resource` serves all three; no `subscribe` (no update notifications exist) and no `listChanged` (the list is static per build).
    ```
  - **3. Per-tool annotations**
    - A table over *every* tool from a live `tools/list`
    - The four hints (readOnly, destructive, idempotent, openWorld)
    - Current value (or "unset → spec default") and recommended value
    - Each justified by what the tool does in code
    - The meaning of each hint, with its spec citation
    - Example (one tool's row, and the profile it should carry):
    ```markdown
    | broadside_deploy | F | T | F | T | rsync --delete transfer to the configured target behind three gates; read-back proves what is served. |
    ```
    ```json
    "annotations": { "readOnlyHint": false, "destructiveHint": true, "idempotentHint": false, "openWorldHint": true }
    ```
  - **4. Completions candidates**
    - Which prompt arguments / resource-template variables should complete, and from which server-held set
    - If no surface exists where completions apply, the doc says so plainly, with the evidence
    - Example (the exchange a candidate would serve):
    ```json
    → { "method": "completion/complete",
        "params": {
          "ref": { "type": "ref/prompt", "name": "deploy" },
          "argument": { "name": "dist_hash", "value": "9f2" } } }

    ← { "result": { "completion": {
          "values": ["9f2c…(hash of the passing verify receipt)"],
          "total": 1, "hasMore": false } } }
    ```
    - Example (the no-surface verdict, as broadside's doc states it):
    ```markdown
    - **Verdict: none.** Live probes return `-32601 method not found` for both `prompts/list` and `resources/templates/list`, and all three resources are fixed URIs with no template variables — there is no argument surface a `completion/complete` handler could serve.
    ```
  - **5. Structured-output candidates**
    - Which tools should declare `outputSchema` and return `structuredContent` (schema shape sketched for the top candidates)
    - Which stay text, and why
    - Example (one candidate's declaration):
    ```json
    "outputSchema": { "type": "object", "properties": { "dist_hash_now": { "type": "string" }, "receipts": { "type": "object", "properties": { "count": { "type": "integer" }, "chain_ok": { "type": "boolean" } } } } }
    ```
  - **6. Gaps summary**
    - The delta between current and recommended, ordered by value
    - The implementation backlog this doc creates
    - Example (one gap entry):
    ```markdown
    - **1. No tool carries any annotation.**
      - Every hint is unset on all five tools, so the spec defaults (readOnly F / destructive T / idempotent F / openWorld T) label the pure-read status tool and the production deploy identically.
      - Fix: set the §3 profiles per tool in `tool_definitions()`.
    ```

---

## 1. Instructions

- **Current state: none.**
  - A live `server/discover` against the installed server returns `supportedVersions`, `capabilities`, `serverInfo` (in `_meta`), and no `instructions`.
  - In source, `get_info` (`src/server.rs`, `impl ServerHandler for BroadsideServer`, in both `main` and the installed build's `9516f70`) builds server info and capabilities only; no instructions are set anywhere in either tree.
- **Counts:** 1,631 chars total; first line 242 chars.
- **Cite:** [MCP schema — `instructions` on the discover/initialize result](https://modelcontextprotocol.io/specification/2026-07-28/schema)
- **What you enter:**

```json
"instructions": "Deploy qompass.ai only through broadside's receipted pipeline: build, then verify, then deploy exactly one dist hash with confirm: true on the deploy call itself — never ship a hash that lacks a passing verify receipt for that identical hash.\nBroadside is the deploy MCP for qompass.ai. broadside_status reads the site tree, the current dist hash, and the append-only receipt log; broadside_build builds deterministically; broadside_verify runs the verify battery; broadside_live_check compares the live site with the deployed manifest. Every build, verify, deploy, and live_check appends a hash-chained receipt; status never guesses — what the log does not prove is null.\nStart with broadside_status (or the broadside://status and broadside://receipts resources) when you only need state. Call broadside_build only when the site tree changed, broadside_verify after a build or before any deploy, and broadside_live_check to check the deployed site.\nDo not call broadside_deploy to test the pipeline: use its dry_run flag, which still requires confirm: true and a passing verify receipt and still appends a receipt. Never deploy a hash copied from anywhere but a verify receipt's outputs.dist_hash or broadside_status.\nIf broadside_status reports receipts.chain_ok false, stop: do not build, verify, or deploy on a broken receipt chain.\nRead every result by its gates and result field — pass, fail, refused, drift, alert. A refused deploy names the failed gate (confirmation, verify_receipt, dist_identity, transfer, readback); a refusal is the gate working, not an error to route around, and a failed read-back is a failed deploy."
```

- **Drafting notes** — each forced by the live surface or the source:
  - The deploy discipline in the string is not advisory colour: every clause is a gate enforced in `src/deploy_live.rs` (`deploy()`: confirmation → verify_receipt → dist_identity → transfer → readback). The string teaches the caller the order so the gates pass first time instead of teaching it by refusal.
  - `dry_run` is **not** a free probe: in source it still requires `confirm: true`, a passing verify receipt for the identical hash, and a matching on-disk dist, and it still appends a deploy receipt (readback gate recorded as `skip`). The string says so.
  - `broadside_live_check` is described in its tool definition as a "read-only check", but it appends a `live_check` receipt and contacts the live site and the production host (see §3) — the string therefore does not call it read-only.

## 2. Capability declarations

- **Source:** the live `server/discover` result (installed server, 2026-12-11).
- **Current declarations, as returned:**

```json
"capabilities": {
  "extensions": { "io.modelcontextprotocol/ui": { "mimeTypes": ["text/html;profile=mcp-app"] } },
  "resources": {},
  "tools": {}
}
```

- **Net:**
  - The declared set is honest for the installed build.
  - Two caveats, both in §6: the missing `instructions` (§1) rides on the discover result, not inside `capabilities`; and this declaration set exists only in the installed build's source (`9516f70`) — `main`'s `get_info` enables tools + resources only, with no extensions.

### completions

- **Current:** undeclared
- **Recommended:** stay undeclared
- **Why:**
  - No surface exists for completions to attach to: live `prompts/list` and `resources/templates/list` both return `-32601 method not found` (see §4).
  - Declaring it would promise a handler with nothing to complete.
- **Cite:** [MCP — Completion](https://modelcontextprotocol.io/specification/2026-07-28/server/utilities/completion)
- **What you enter** (only if a surface existed — broadside enters nothing):

```json
"completions": {}
```

### experimental

- **Current:** undeclared
- **Recommended:** stay undeclared
- **Why:**
  - The server offers no experimental, non-standard capability.
  - Everything it does is in the era's core surface or the one declared extension.
- **Cite:** [MCP schema — `experimental` capability map](https://modelcontextprotocol.io/specification/2026-07-28/schema)
- **What you enter** (broadside enters nothing):

```json
"experimental": {}
```

### extensions

- **Current:** `io.modelcontextprotocol/ui` with `mimeTypes: ["text/html;profile=mcp-app"]`
- **Recommended:** keep, unchanged
- **Why:**
  - Backed in the installed build's code: `src/app.rs` (at `9516f70`) renders the receipt log as the `ui://broadside/receipt-log` resource, and `broadside_status`'s tool definition carries the `_meta.ui.resourceUri` link to it.
  - Verified live: the extension is in the discover result, the resource is in `resources/list` (with its `_meta.ui` CSP/permissions block), and the link is on the tool.
  - **Divergence:** `main` has neither `src/app.rs` nor this declaration — keeping it requires the apps surface to land on `main` (§6 gap 3).
- **Cite:** [MCP — Extensions overview](https://modelcontextprotocol.io/extensions/overview)
- **What you enter:**

```json
"extensions": { "io.modelcontextprotocol/ui": { "mimeTypes": ["text/html;profile=mcp-app"] } }
```

### logging

- **Current:** undeclared
- **Recommended:** stay undeclared
- **Why:**
  - The server emits no `notifications/message`; its diagnostics go to stderr.
  - Logging is also deprecated in the 2026-07-28 era.
  - Nothing to declare.
- **Cite:** [MCP — Logging](https://modelcontextprotocol.io/specification/2026-07-28/server/utilities/logging)
- **What you enter** (broadside enters nothing):

```json
"logging": {}
```

### prompts

- **Current:** undeclared
- **Recommended:** stay undeclared
- **Why:**
  - The server defines no prompts: live `prompts/list` returns `-32601 method not found` — there is not even an empty-list handler.
  - Its guidance to callers belongs in `instructions` (§1), not in prompt templates it does not have.
- **Cite:** [MCP — Prompts](https://modelcontextprotocol.io/specification/2026-07-28/server/prompts)
- **What you enter** (broadside enters nothing):

```json
"prompts": { "listChanged": false }
```

### resources

- **Current:** declared `{}`
- **Recommended:** keep `{}`
- **Why:**
  - Backed: live `resources/list` returns three resources — `broadside://receipts` (the raw receipt log), `broadside://status` (the `broadside_status` payload), and `ui://broadside/receipt-log` (the MCP Apps rendering) — and `read_resource` in the installed build's `src/server.rs` serves all three; any other URI is a typed refusal (`unknown resource: <uri>`).
  - No `subscribe` — no resource-update notifications exist (the receipt log changes on disk, but no notification is emitted).
  - No `listChanged` — the list is three static entries per build; both flags correctly absent.
  - **Divergence:** `main`'s `resource_definitions()` returns only the two JSON resources.
- **Cite:** [MCP — Resources](https://modelcontextprotocol.io/specification/2026-07-28/server/resources)
- **What you enter:**

```json
"resources": {}
```

### tools

- **Current:** declared `{}`
- **Recommended:** keep `{}`
- **Why:**
  - Backed: 5 tools served from compiled-in definitions (`tool_definitions()`, `src/server.rs`).
  - No `listChanged` — the tool list cannot change within a build, so the flag's absence is accurate.
- **Cite:** [MCP — Tools](https://modelcontextprotocol.io/specification/2026-07-28/server/tools)
- **What you enter:**

```json
"tools": {}
```

## 3. Per-tool annotations

- **Source:** live `tools/list` against the installed server — **5 tools, and not one carries an `annotations` object.**
  - In source, `tool_definitions()` builds each tool with `Tool::new(name, description, map)` and sets nothing else (the installed build adds only the `_meta.ui` link on `broadside_status`).
  - So every hint below is currently **unset → spec default**, for every tool.
- **Cite:** [MCP — Tools (annotations)](https://modelcontextprotocol.io/specification/2026-07-28/server/tools)
- **What you enter — the pure-read profile** (`broadside_status`):

```json
"annotations": { "readOnlyHint": true, "destructiveHint": false, "idempotentHint": true, "openWorldHint": false }
```

- **What you enter — the receipt-appending check profile** (`broadside_live_check`):

```json
"annotations": { "readOnlyHint": false, "destructiveHint": false, "idempotentHint": false, "openWorldHint": true }
```

- **What you enter — the build profile** (`broadside_build`):

```json
"annotations": { "readOnlyHint": false, "destructiveHint": true, "idempotentHint": false, "openWorldHint": false }
```

- **What you enter — the verify profile** (`broadside_verify`):

```json
"annotations": { "readOnlyHint": false, "destructiveHint": false, "idempotentHint": false, "openWorldHint": true }
```

- **What you enter — the deploy profile** (`broadside_deploy`):

```json
"annotations": { "readOnlyHint": false, "destructiveHint": true, "idempotentHint": false, "openWorldHint": true }
```

- **What each hint means** (spec wording, [MCP schema — `ToolAnnotations`](https://modelcontextprotocol.io/specification/2026-07-28/schema)):
  - **`readOnlyHint`** — if true, the tool does not modify its environment.
    - Default when omitted: **false**.
    - Cite: [MCP schema — `ToolAnnotations`](https://modelcontextprotocol.io/specification/2026-07-28/schema)
  - **`destructiveHint`** — if true, the tool may perform destructive updates to its environment; if false, the tool performs only additive updates.
    - Meaningful only when `readOnlyHint` is false.
    - Default when omitted: **true**.
    - Cite: [MCP schema — `ToolAnnotations`](https://modelcontextprotocol.io/specification/2026-07-28/schema)
  - **`idempotentHint`** — if true, calling the tool repeatedly with the same arguments will have no additional effect on its environment.
    - Meaningful only when `readOnlyHint` is false.
    - Default when omitted: **false**.
    - Cite: [MCP schema — `ToolAnnotations`](https://modelcontextprotocol.io/specification/2026-07-28/schema)
  - **`openWorldHint`** — if true, the tool may interact with an "open world" of external entities; if false, the tool's domain of interaction is closed.
    - The schema's own example: the world of a web search tool is open, whereas that of a memory tool is not.
    - Default when omitted: **true**.
    - Cite: [MCP schema — `ToolAnnotations`](https://modelcontextprotocol.io/specification/2026-07-28/schema)
  - **Standing caveat (the schema's own note):** all annotation properties are *hints* — they are not guaranteed to faithfully describe tool behaviour, and clients should never make tool-use decisions based on annotations received from untrusted servers.
    - Cite: [MCP — Tools](https://modelcontextprotocol.io/specification/2026-07-28/server/tools)

- **The receipt-log fact that drives four of the five rows:**
  - Every action tool appends to the append-only, hash-chained receipt log (`src/receipts.rs`; schema of record `docs/RECEIPT-SCHEMA.md`) — including on refusal and failure.
  - An append is a modification of the server's environment, and a repeat call appends a *new* receipt (new `seq`, new `hash`), so no receipt-appending tool is read-only or idempotent, however read-only its *target* is.

| Tool | readOnly | destructive | idempotent | openWorld | Justification (from source) |
|---|---|---|---|---|---|
| broadside_status | unset → F → **T** | unset → T → **F** | unset → F → **T** | unset → T → **F** | The one pure read: `status()` in `src/deploy_live.rs` reads git state, the dist manifest, the receipt log, the key record, and the honeypot manifest, and appends nothing. Closed world: only the server's configured site root and state dir. |
| broadside_live_check | unset → F → **F** | unset → T → **F** | unset → F → **F** | unset → T → **T** | Its description calls it "read-only", and it never modifies the live site — but it **appends a `live_check` receipt**, so readOnly stays F and a repeat is a new receipt (idempotent F). Additive only toward its environment (destructive F). Open world T: it fetches the live site's routes + JWKS over HTTP (`http::get` on `cfg.base_url`) and reads the production host's access log over SSH (`canary_log_readback`, `src/deploy_live.rs`). |
| broadside_build | unset → F → **F** | unset → T → **T** | unset → F → **F** | unset → T → **F** | `pipeline::build` runs `cargo leptos build --release` and the prerender script in the configured site root, **replacing the current `dist/` tree** — the previous dist hash ceases to exist on disk, which is a destructive (overwriting) update, not an additive one — and appends a build receipt (idempotent F). Closed world: the configured tree and its local toolchain only. |
| broadside_verify | unset → F → **F** | unset → T → **F** | unset → F → **F** | unset → T → **T** | `pipeline::verify` never modifies the dist; its writes are additive receipts (the verify receipt, plus a `quarantine` receipt when the citation pipeline newly blacklists a source) — destructive F, idempotent F. Open world T: citation verification **fetches the cited external URLs** and queries the Crossref and DataCite APIs (`src/citations.rs`: `verify_url`, `http::get_with_accept` against `crossref_base` / `datacite_base`). |
| broadside_deploy | unset → F → **F** | unset → T → **T** | unset → F → **F** | unset → T → **T** | The fleet's clearest outward, destructive tool — exact semantics below. |

- **`broadside_deploy` — the exact justification** (all from `deploy()` in `src/deploy_live.rs`):
  - **Gates, in order, each receipted:** (1) `confirmation` — `confirm: true` on *this* call, else the deploy is refused and the refusal is receipted; (2) `verify_receipt` — a passing verify receipt whose `outputs.dist_hash` equals the requested `dist_hash`, else refused; (3) `dist_identity` — the on-disk dist is re-hashed and must still equal that hash, else refused.
  - **Transfer (the destructive, open-world act):** `rsync -az --delete` of the dist tree to the configured deploy target — over SSH (`-e "ssh -i <key> …"`) when the target is remote, plain `rsync` when it is a local staging directory. `--delete` means files on the target that are not in the dist are **deleted**, and dist files **overwrite** what is served: destructive T by the spec's own definition, and openWorld T because the target is an external entity (the production host in the production configuration).
  - **`dry_run: true`** changes exactly two things: the transfer runs as `rsync --dry-run` (nothing is transferred) and the read-back is skipped (gate recorded `skip`). It does **not** waive any gate: confirmation, verify receipt, and dist identity are all still enforced, and a receipt is still appended.
  - **Read-back:** after a real transfer, production targets are proven by fetching the key routes + JWKS over HTTP and comparing body hashes against the deployed manifest (staging targets by re-hashing the target tree); a failed read-back makes the receipt — and the tool result — a **fail**, not a pass.
  - **Idempotent F:** a repeat call with the same arguments re-runs the gates, re-transfers, and appends a new receipt — the served tree converges, but the call is not without additional effect.
  - **Result shape:** receipts with `result` `fail` or `refused` are returned as `isError` results carrying the receipt JSON as text (`receipt_result`, `src/server.rs`); a missing `dist_hash` is a plain `{"error": "dist_hash is required"}` error.

## 4. Completions candidates

- **Verdict: none — plainly, with the evidence.**
- **Why:**
  - Completions attach to prompt arguments and resource-template variables.
  - Live probes of the installed server return `-32601 method not found` for **both** `prompts/list` and `resources/templates/list`.
  - All three resources are fixed URIs (`broadside://receipts`, `broadside://status`, `ui://broadside/receipt-log`) with no template variables.
  - There is no argument surface a `completion/complete` handler could serve, so the `completions` capability stays undeclared (§2).
- **The near-miss worth recording:**
  - `broadside_deploy`'s and `broadside_verify`'s `dist_hash` arguments are chosen from a server-held set (the current dist hash and the hashes covered by passing verify receipts — both visible through `broadside_status`), which *looks* like a completions candidate.
  - But completions do not apply to tool arguments — only to prompt arguments and resource-template variables.
  - If broadside ever grows a prompt (e.g. a "deploy" prompt taking a `dist_hash` argument), that argument becomes the first real candidate, completing from the receipt log's passing verify receipts.
  - Until then: nothing to build.
- **Cite:** [MCP — Completion](https://modelcontextprotocol.io/specification/2026-07-28/server/utilities/completion)
- **What you enter** (the exchange shape, for when a surface exists — broadside serves none today):

```json
→ { "method": "completion/complete",
    "params": {
      "ref": { "type": "ref/prompt", "name": "deploy" },
      "argument": { "name": "dist_hash", "value": "9f2" } } }

← { "result": { "completion": {
      "values": ["9f2c…(hash of the passing verify receipt)"],
      "total": 1, "hasMore": false } } }
```

## 5. Structured-output candidates

- **The baseline is the opposite of the fleet's usual finding:**
  - No tool returns `structuredContent`: `text_result` in `src/server.rs` wraps every result as a single text content block holding the JSON string.
  - No tool declares an `outputSchema` (verified live in `tools/list`).
  - Yet every payload is already JSON with a stable, documented shape — the declaration work is cheap precisely because the shapes are pinned elsewhere.
- **Recommendation:** declare `outputSchema` and return `structuredContent` alongside the existing text, receipts first.
- **Cite:** [MCP — Tools (`outputSchema` / `structuredContent`)](https://modelcontextprotocol.io/specification/2026-07-28/server/tools)

- **Candidate 1 — the receipt (build / verify / deploy / live_check)** (one shared schema; the deploy receipt is the evidence of the fleet's one outward act, so it leads)
  - Shape is `broadside.receipt` v1, the schema of record in `docs/RECEIPT-SCHEMA.md`: one hash-chained line per action, `result` ∈ `pass | fail` (+ `refused` for deploy, `drift | alert` for live_check).
  - **What you enter:**

```json
"outputSchema": { "type": "object", "properties": { "schema": { "const": "broadside.receipt" }, "version": { "const": 1 }, "seq": { "type": "integer" }, "ts": { "type": "string" }, "actor": { "type": "string" }, "action": { "enum": ["build", "verify", "deploy", "live_check", "quarantine"] }, "site_head": { "type": ["string", "null"] }, "inputs": { "type": "object" }, "outputs": { "type": "object" }, "gates": { "type": "array", "items": { "type": "object", "properties": { "name": { "type": "string" }, "result": { "enum": ["pass", "fail", "skip"] }, "detail": { "type": "string" } }, "required": ["name", "result"] } }, "result": { "type": "string" }, "prev_hash": { "type": "string" }, "hash": { "type": "string" } }, "required": ["schema", "version", "seq", "action", "result", "hash"] }
```

- **Candidate 2 — broadside_status** (the payload every caller reads before acting; also the `broadside://status` resource body)
  - Shape pinned from `status()` in `src/deploy_live.rs`; the per-action `latest` entries carry `seq / ts / result / dist_hash`, and absent state is explicit `null`, never inferred.
  - **What you enter:**

```json
"outputSchema": { "type": "object", "properties": { "site_root": { "type": "string" }, "site_head": { "type": ["string", "null"] }, "site_dirty_files": { "type": "array", "items": { "type": "string" } }, "dist_hash_now": { "type": ["string", "null"] }, "receipts": { "type": "object", "properties": { "count": { "type": "integer" }, "chain_ok": { "type": "boolean" }, "path": { "type": "string" } }, "required": ["count", "chain_ok"] }, "latest": { "type": "object" }, "key_record": { "type": ["object", "null"] }, "honeypot_manifest": { "type": ["object", "null"] }, "deploy_target": { "type": "string" }, "target_is_production": { "type": "boolean" } }, "required": ["receipts", "deploy_target", "target_is_production"] }
```

- **Candidate 3 — the receipt log as a whole (`broadside://receipts` resource)**
  - Not a tool, so no `outputSchema` applies — but the resource already serves the Candidate-1 schema line by line as `application/json` text, and vongola consumes it exactly that way (`docs/VONGOLA-SEAM.md`). No change recommended; recorded so the seam is not "fixed" by accident.
- **What stays text: error results, deliberately.**
  - A plain failure is `{"error": msg}` text (e.g. `dist_hash is required`, `unknown tool`).
  - Receipt-shaped failures (`fail` / `refused`) are **not** in this class: they are Candidate-1 receipts returned with `isError` set, and they should carry the same `structuredContent` as a passing receipt — the gates array is exactly what a client needs machine-readable when a deploy is refused.
  - The `isError` flag already carries the machine-readable part of a plain error.

## 6. Gaps summary — the backlog this doc creates, ordered by value

- **1. No tool carries any annotation — so the spec defaults misdescribe all five, and the one genuine outward act is indistinguishable from a status read.**
  - Every hint is unset on every tool, so a client applying the spec's defaults sees readOnly F / destructive T / idempotent F / openWorld T for *all five*: the pure-read `broadside_status` looks destructive and open-world, while `broadside_deploy` — an `rsync --delete` transfer to the production target behind a per-call confirmation — carries no explicit signal of what it is.
  - Fix: set the five profiles in §3 in `tool_definitions()` (per-tool, not a blanket helper: no two tools share a full profile except by coincidence of values).
- **2. No `instructions`.**
  - Every client session currently meets a deploy server as a bare tool list; the pipeline order, the `dry_run` caveats, the broken-chain stop, and the refusal semantics are exactly what the field exists to carry.
  - Fix: set the §1 string in `get_info`. One string, no surface change.
- **3. The installed surface is not on `main`.**
  - The live server is 0.2.0 from `pax/broadside-apps-20261209` (`9516f70`): UI extension, third resource (`ui://broadside/receipt-log`), and the `broadside_status` Apps link all exist only there. `main` (1.0.0, 97b0a81) declares tools + resources only and serves two resources.
  - Until that branch lands, any rebuild from `main` silently *loses* declared capability, and this doc's §2/§3 describe a surface `main` cannot reproduce.
  - Fix: land the apps branch (an Owner act, outside this doc), then re-probe and re-issue this doc against the landed tree.
- **4. `outputSchema` declared on 0 of 5 tools, and `structuredContent` returned by 0 of 5 — despite both payload shapes already being pinned.**
  - The receipt schema is a document of record (`docs/RECEIPT-SCHEMA.md`) and the status shape is fixed in code; clients still have to parse text to consume either.
  - Fix: declare the §5 schemas (receipt first, status second) and emit `structuredContent` alongside the existing text.
- **5. `prompts/list` and `resources/templates/list` answer `-32601 method not found` instead of an empty list.**
  - A minor conformance wart: a client probing for surfaces the server honestly does not have gets an error, not an empty result.
  - Fix: answer both with empty lists at the guard/handler layer. No capability declaration changes — neither surface exists.
- **Everything else probed needs no work:**
  - The capability declarations (for the installed build)
  - The extensions declaration
  - The absence of completions and prompts
