// SPDX-License-Identifier: AGPL-3.0-only
//! The three `disallowed-types` entries of argon2 (ADR 0002 section 2.4).
//! Fully qualified paths and no `use`, so each line is one hit.

pub fn default_hasher() {
    // Library default: 19 MiB, t=2, p=1.
    let _ = argon2::Argon2::default();
    // Library default: 19 MiB, t=2, p=1.
    let _ = argon2::Params::default();
    // Its `build()` falls back to the same library defaults.
    let _ = argon2::ParamsBuilder::new();
}
