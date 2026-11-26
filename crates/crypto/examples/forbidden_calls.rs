// SPDX-License-Identifier: AGPL-3.0-only
//! Negative control for `clippy.toml`: reads the forbidden clocks (the system
//! time and the monotonic `Instant`, each read once and each lapse asked once),
//! so
//! `cargo clippy --example forbidden_calls --features lint-negative-controls`
//! must report exactly one `disallowed_methods` error per entry. `tests/clippy_disallowed.rs`
//! runs it and fails if the lint stays quiet (a rule that names something
//! unreachable would forbid nothing). Never part of a normal build: the example
//! needs the `lint-negative-controls` feature.
//!
//! The libsignal entries (the Kyber prekey generator of spike S1 and the key
//! types and functions of the key adapter) cannot be called here without naming a banned
//! key type; their control is the guard fixture
//! `tools/guards/fixtures/clippy-bans/workspace/bans`.
#![allow(
    clippy::missing_panics_doc,
    reason = "throwaway negative control, never run"
)]

fn main() {
    let wall = std::time::SystemTime::now();
    let _wall_lapse = wall.elapsed();
    let started = std::time::Instant::now();
    let _lapse = started.elapsed();
}
