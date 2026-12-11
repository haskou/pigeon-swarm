// SPDX-License-Identifier: AGPL-3.0-only
//! Negative control for the AES-256-GCM key constructors of the key adapter in the
//! `disallowed-methods` of `clippy.toml`: builds a wrap key and an object key from
//! chosen bytes, so clippy must report exactly one `disallowed_methods` error per
//! call (2). `tests/clippy_disallowed.rs` runs it and fails on any other count. Never
//! part of a normal build (it needs the `lint-negative-controls` feature) and never run.
#![allow(
    clippy::missing_panics_doc,
    reason = "throwaway negative control, never run"
)]

use pigeon_crypto_base::secret::Secret;

fn main() {
    let _ = pigeon_keys::aead::WrapKey::new(Secret::zeroed());
    let _ = pigeon_keys::aead::ObjectKey::new(Secret::zeroed());
}
