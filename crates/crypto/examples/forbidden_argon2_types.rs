// SPDX-License-Identifier: AGPL-3.0-only
//! Negative control for the argon2 `disallowed-types` of `clippy.toml` (ADR 0002
//! section 2.4): `Argon2::default()` and `Params::default()` are trait-impl
//! methods that clippy cannot name by path, so the types themselves are
//! forbidden outside the `kdf` module. Fully qualified paths and no `use`, so
//! each line produces exactly one `disallowed_types` error (3).
//! `tests/clippy_disallowed.rs` runs it and fails on any other count. Never
//! part of a normal build: the example needs the `lint-negative-controls`
//! feature.
#![allow(
    clippy::missing_panics_doc,
    reason = "throwaway negative control, never run"
)]

fn main() {
    // Library default: 19 MiB, t=2, p=1.
    let _ = argon2::Argon2::default();
    // Library default: 19 MiB, t=2, p=1.
    let _ = argon2::Params::default();
    // Its `build()` falls back to the same library defaults.
    let _ = argon2::ParamsBuilder::new();
}
