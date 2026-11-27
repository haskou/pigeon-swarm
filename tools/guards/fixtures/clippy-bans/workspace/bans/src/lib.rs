// SPDX-License-Identifier: AGPL-3.0-only
//! One planted use of every entry of `tools/guards/clippy-bans.toml`, each
//! exactly once in this crate (`tests/clippy_bans.rs`). A new entry needs a use
//! here or the test fails.
//!
//! The argon2 methods are called on values handed out by the `producer` crate,
//! so this crate never spells `Argon2`, `Params` or `ParamsBuilder`: the type
//! entries have their own use in `argon2_types`, and a type that is never
//! spelled is not seen by `disallowed-types` (see the `never-spelled` member).
// `clippy::all` is not allowed here: it contains `disallowed_methods` and
// `disallowed_types`, which are the lints under test.
#![allow(
    deprecated,
    unused,
    reason = "throwaway fixture, never run; only the disallowed-* lints matter"
)]

pub mod argon2_methods;
pub mod argon2_types;
pub mod libsignal;
pub mod libsignal_decrypt;
pub mod libsignal_keys;
pub mod ml_dsa_calls;
pub mod pigeon_crypto_calls;
pub mod rand_bans;
