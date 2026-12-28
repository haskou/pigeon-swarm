// SPDX-License-Identifier: AGPL-3.0-only
//! ADR 0008 section 2.11: the known-answer file of the hybrid factor kind,
//! `tests/vectors/factor_hybrid_kat.txt`. Checked here are the shape of the
//! file, its peer point with this crate's own `p256`, and the ADR text. The
//! derives are checked where the product code is: the factor in
//! `pigeon-crypto-primitives` (`src/factor/hybrid/tests.rs`) and, with a chip of
//! real software keys, in this crate (`src/factor/hybrid_tests.rs`).

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::collections::BTreeMap;

use sha2::{Digest, Sha256};

use crate::factor_vectors::{hash_to_curve, parse_vectors};
use crate::support::{from_hex, hex};

const VECTOR_FILE: &str = include_str!("../vectors/factor_hybrid_kat.txt");
const ADR_0008_PATH: &str = "../../docs/adr/0008-keystore-second-factor.md";

/// Every key of the file, exactly once, with the length of its value in bytes
/// (0 for the one text value).
const EXPECTED: [(&str, usize); 21] = [
    ("device_scalar", 32),
    ("macos-se-hybrid.peer_dst", 0),
    ("macos-se-hybrid.peer_pub", 65),
    ("macos-se-hybrid.ecdh", 32),
    ("kem.d", 32),
    ("kem.z", 32),
    ("kem.m", 32),
    ("kem.public_key", 1568),
    ("kem.secret_key", 3168),
    ("kem.ciphertext", 1568),
    ("kem.secret", 32),
    ("macos-se-hybrid.factor", 32),
    ("changed_0.kem_secret", 32),
    ("changed_0.factor", 32),
    ("changed_1567.kem_secret", 32),
    ("changed_1567.factor", 32),
    ("not.swapped.factor", 32),
    ("not.unbound.factor", 32),
    ("not.unseparated.factor", 32),
    ("common.macos-se-hybrid.factor", 32),
    ("chain.A_1MiB.macos-se-hybrid.unlock_v1.wrap_key", 32),
];

fn vectors() -> BTreeMap<String, String> {
    let keys = EXPECTED.map(|(key, _)| key);
    parse_vectors(VECTOR_FILE, &keys).expect("factor_hybrid_kat.txt is well formed")
}

#[test]
fn the_file_has_exactly_the_documented_keys_and_lengths() {
    let vectors = vectors();
    for (key, length) in EXPECTED {
        if length > 0 {
            assert_eq!(from_hex(&vectors[key]).len(), length, "{key}");
        }
    }
}

/// A vector of a wrong construction equal to the right one would let that
/// construction pass.
#[test]
fn every_factor_of_the_file_is_another_value() {
    let vectors = vectors();
    let factors: Vec<&String> = vectors
        .iter()
        .filter(|(key, _)| key.ends_with(".factor"))
        .map(|(_, value)| value)
        .collect();
    let mut different = factors.clone();
    different.sort();
    different.dedup();
    assert_eq!((factors.len(), different.len()), (7, 7));
}

#[test]
fn the_peer_point_is_the_hash_to_curve_of_the_dst_of_the_kind() {
    let vectors = vectors();
    let dst = &vectors["macos-se-hybrid.peer_dst"];
    assert_eq!(dst, "pigeon.factor.macos-se-hybrid.peer.v1");
    assert_eq!(
        vectors["macos-se-hybrid.peer_pub"],
        hash_to_curve(dst.as_bytes(), b"")
    );
}

/// The ADR prints every line of the file, a value above 65 bytes as
/// `key = sha256:` and the SHA-256 of its bytes.
#[test]
fn adr_0008_prints_the_same_hybrid_vectors_as_the_file() {
    let adr = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join(ADR_0008_PATH);
    let adr = std::fs::read_to_string(adr).expect("ADR 0008 is readable");
    let vectors = vectors();
    for (key, length) in EXPECTED {
        let value = &vectors[key];
        let line = if length > 65 {
            format!("{key} = sha256:{}", hex(&Sha256::digest(from_hex(value))))
        } else {
            format!("{key} = {value}")
        };
        assert!(
            adr.lines().any(|text| text.trim() == line),
            "ADR 0008 lacks `{line}`"
        );
    }
}
