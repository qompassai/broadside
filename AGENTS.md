# AGENTS.md — broadside

## What this repo is

Broadside is a small, deterministic Rust MCP server (crate and binary `broadside-mcp`, version 1.0.0, Rust edition 2024) that builds, verifies, and deploys qompass.ai, and publishes the estate's Agent Card JWKS at `/.well-known/jwks.json` from a signed key record. It is registered as `ai.qompass/broadside` in `server.json`, with its agent card in `.well-known/agent-card.json`.

Every build, verify, deploy, and live check appends to an append-only receipt log (`broadside.receipt` v1; schema in `docs/RECEIPT-SCHEMA.md`). Vongola consumes that log and stays read-only — see `docs/VONGOLA-SEAM.md`. Deploy ships exactly one dist hash, and only behind a passing verify receipt for that identical hash, a per-call confirmation, and a live read-back. The design also carries a honeypot layer: signed canary manifests, injection quarantine in the fetch pipeline, and hash-chained evidence packets — and no hack-back, ever.

## Layout

- `src/` — the server (single binary, `src/main.rs`)
- `docs/` — `P0-CENSUS.md`, `P4-SCOPING.md`, `RECEIPT-SCHEMA.md`, `SIGNING-REQUEST.md`, `VONGOLA-SEAM.md`
- `deploy/`, `examples/`, `tests/`, `assets/` (the README progress tracker is `assets/tracker.svg`)
- `CHECKLIST.md` — the gate record: every item traces to a stage gate in the programme documents and closes only on verified evidence. The README tracker is generated from it; do not move the bar by editing the tracker by hand.

## Build and test

- Rust toolchain is pinned by `rust-toolchain.toml`; the crate builds and tests with Cargo (`cargo build`, `cargo test`).
- `bacon.toml` / `.bacon-locations` are present for the bacon job runner during development.
- MCP framing is on rmcp, pinned `=3.8.0` with default features off and the `server` feature — the fleet pin (one rmcp version across every estate server; bumps are single fleet events, per the comment in `Cargo.toml`). Other core dependencies: tokio, serde/serde_json, sha2, base64, ed25519-dalek.

## Conventions

- Determinism and evidence first: a gate in `CHECKLIST.md` closes only on gated evidence, never on assertion.
- Never weaken the deploy rule: one dist hash, a passing verify receipt for that same hash, a per-call confirmation, and a live read-back — all four, every time.
- Receipts are append-only. Do not rewrite or truncate the receipt log.
- Keep `server.json` and `.well-known/agent-card.json` truthful about the server's name, version, and capabilities when the surface changes.
- Licence is Apache-2.0 (`LICENSE`). Personal names do not go into repo artefacts; the crate author is recorded as Qompass AI.
