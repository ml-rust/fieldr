# AGENTS.md

Workspace rules for `fieldr` — pure-Rust industrial OT wire codecs, client I/O abstractions, and PDU register-block coalescing.

## Domain Boundary

- **In scope**: pure-Rust wire codecs (Modbus TCP/RTU, TPKT/COTP/S7comm), client I/O traits, typed VTQ (`Sample`, `Value`, `Quality`, `TimestampOrigin`), PDU register-block coalescing math (Modbus 125-register limit, S7 PDU packing), and protocol-level SBO wire frames.
- **Out of scope**: broker daemons, supervisory SBO/TTL/RBAC engines, HA socket gating, time-series storage, and UI layers.

## Architectural Invariants

- **Zero `unsafe`**: `unsafe_code = "forbid"` across the entire workspace.
- **Strict lint policy**: `unwrap_used`, `expect_used`, `panic`, `todo`, `unimplemented`, and `unreachable` are `"deny"`; `missing_docs` is `"warn"`. Return typed `FieldError` values everywhere.
- **Wiring-only module roots**: `lib.rs` and `mod.rs` files contain only module declarations and `pub use` re-exports — never implementations, structs, or tests.
- **Offline-first minimal dependencies**: Keep protocol codec crates free of heavy runtime or network dependencies so codecs build cleanly offline and remain deterministic.

## Public Repo Hygiene

- Never put internal plans, research notes, strategic direction, or dev logs in `README.md`, `docs/`, code comments, or commits. Keep them in gitignored `research/`, `plans/`, or `devlog/`.
- Commit `Cargo.lock` only when resolved against published crates.io versions. Never commit `.cargo/config.toml`, machine-local paths, or downstream deployment details.

## Build & Test

Check before committing:
- `cargo fmt --all -- --check`
- `cargo clippy --workspace --all-targets -- -D warnings`
- `cargo doc --workspace --no-deps` (with `RUSTDOCFLAGS="-D warnings"`)
- `cargo nextest run --workspace --all-targets`
- `cargo test --workspace --doc`
