// SPDX-License-Identifier: AGPL-3.0-only
//! Negative control for `clippy.toml`: calls both forbidden methods, so
//! `cargo clippy --example forbidden_calls --features lint-negative-controls`
//! must report exactly two `disallowed_methods` errors. `tests/clippy_disallowed.rs`
//! runs it and fails if the lint stays quiet (a rule that names something
//! unreachable would forbid nothing). Never part of a normal build: the example
//! needs the `lint-negative-controls` feature.
#![allow(
    clippy::missing_panics_doc,
    clippy::expect_used,
    reason = "throwaway negative control, never run"
)]

use libsignal_protocol::{KyberPreKeyId, KyberPreKeyRecord, PrivateKey, kem};

fn main() {
    let _now = std::time::SystemTime::now();
    let signing_key = PrivateKey::deserialize(&[1_u8; 32]).expect("32 bytes");
    let _record = KyberPreKeyRecord::generate(
        kem::KeyType::Kyber1024,
        KyberPreKeyId::from(1),
        &signing_key,
    );
}
