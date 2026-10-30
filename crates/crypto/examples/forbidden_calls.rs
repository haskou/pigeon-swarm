// SPDX-License-Identifier: AGPL-3.0-only
//! Negative control for `clippy.toml`: calls the forbidden system clock, so
//! `cargo clippy --example forbidden_calls --features lint-negative-controls`
//! must report exactly one `disallowed_methods` error. `tests/clippy_disallowed.rs`
//! runs it and fails if the lint stays quiet (a rule that names something
//! unreachable would forbid nothing). Never part of a normal build: the example
//! needs the `lint-negative-controls` feature.
//!
//! The libsignal entries (the Kyber prekey generator of spike S1 and the key
//! types and functions of PS-785) cannot be called here without naming a banned
//! key type; their control is the guard fixture
//! `tools/guards/fixtures/clippy-bans/workspace/bans`.
#![allow(
    clippy::missing_panics_doc,
    reason = "throwaway negative control, never run"
)]

fn main() {
    let _now = std::time::SystemTime::now();
}
