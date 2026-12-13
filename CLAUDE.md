# CLAUDE.md — broadside

`AGENTS.md` in this repository is the primary instruction file. Read it first and follow it; this file only adds Claude Code notes.

## Claude Code notes

- Start from `CHECKLIST.md` and `docs/`: the checklist is the gate record (19 of 28 gates closed at the last README update, 2026-11-10), and `docs/RECEIPT-SCHEMA.md` and `docs/VONGOLA-SEAM.md` define the receipt format and the read-only seam with vongola. Do not re-derive those contracts from the code alone.
- Verify Rust changes with Cargo (`cargo build`, `cargo test`) using the toolchain pinned in `rust-toolchain.toml` before calling work done.
- The rmcp pin (`=3.8.0`) is a fleet-wide pin, not a local choice: do not bump it in this repo alone.
- Treat any deploy-path work as consequential: the verify-receipt, per-call confirmation, and live read-back requirements in `AGENTS.md` are not optional steps to skip for convenience.
- Signing material and keys are never to be committed or printed; the JWKS is published from a signed key record, and `docs/SIGNING-REQUEST.md` describes that flow.
