// SPDX-License-Identifier: AGPL-3.0-only
//! `pq_key_hash` and `AccountId` against the Python oracle
//! (`tests/vectors/account_id_v2_oracle.py`, spec section 3.13.7), and one test
//! per half of the `AccountId` input. The keys are derived from the vector seeds
//! of the test mothers with the real derivations; the expected values are
//! literals of the oracle's output (`tests/vectors/account_id_v2.txt`).

use std::fmt::Write as _;

use super::*;
use crate::mothers;
use crate::seed::Seed;

/// The oracle's `vector<n>.pq_key_hash` and `vector<n>.account_id` rows.
const VECTORS: [(&str, &str); 3] = [
    (
        "56dfb776407410ba1a25f24b3ff56d319661af417e6127ba469b82dc9856e0fc",
        "6db3fbae3505b94f3bdf3b918903b22553dc7a04de2e8daa9273a18de667aaef",
    ),
    (
        "e45d314d35b5460054ff895008e46026de26ace94483f5439697fb6a5f68f933",
        "51e1381c4330d923c063cabd70e0177e6cd62dcc0682e61df18744a3f56971b3",
    ),
    (
        "236d0a4c4b105e08ed66cab2ebcfb4d2e3ad1250e40a3869a1a8a0fd6ae6368e",
        "38e793fa8a025c611199cad590241c12efd38fbdca9732e217fcc2f36c5eea65",
    ),
];

fn hex(bytes: &[u8]) -> String {
    bytes.iter().fold(String::new(), |mut text, byte| {
        let _ = write!(text, "{byte:02x}");
        text
    })
}

fn vector_seeds() -> [Seed; 3] {
    [
        mothers::seed_a().expect("seed a"),
        mothers::seed_b().expect("seed b"),
        mothers::seed_c().expect("seed c"),
    ]
}

fn identity_of(seed: &Seed) -> IdentityPublicKey {
    seed.identity()
        .expect("identity")
        .public_key()
        .expect("public key")
}

fn identity_pq_of(seed: &Seed) -> IdentityPqPublicKey {
    seed.identity_pq()
        .expect("identity pq")
        .public_key()
        .expect("public key")
}

#[test]
fn pq_key_hash_matches_the_python_oracle() {
    for (seed, (pq_key_hash, _)) in vector_seeds().iter().zip(VECTORS) {
        let hash = IdentityPqKeyHash::of(&identity_pq_of(seed));
        assert_eq!(hex(hash.as_bytes()), pq_key_hash);
    }
}

#[test]
fn account_id_v2_matches_the_python_oracle() {
    for (seed, (_, account_id)) in vector_seeds().iter().zip(VECTORS) {
        let hash = IdentityPqKeyHash::of(&identity_pq_of(seed));
        let account = AccountId::of(&identity_of(seed), &hash);
        assert_eq!(hex(account.as_bytes()), account_id);
    }
}

/// `Seed::account_id` is the one derivation of an account from a seed: it gives
/// the oracle's account for each vector seed, and three seeds give three accounts.
#[test]
fn seed_account_id_matches_the_python_oracle() {
    let accounts: Vec<String> = vector_seeds()
        .iter()
        .map(|seed| hex(seed.account_id().expect("account").as_bytes()))
        .collect();
    let expected: Vec<&str> = VECTORS.iter().map(|(_, account_id)| *account_id).collect();
    assert_eq!(accounts, expected);
}

/// Only the classical half differs: the identity key must be in the input.
#[test]
fn accounts_with_the_same_pq_key_hash_and_different_classical_keys_differ() {
    let [seed_a, seed_b, _] = vector_seeds();
    let shared_hash = IdentityPqKeyHash::of(&identity_pq_of(&seed_a));
    assert_ne!(
        AccountId::of(&identity_of(&seed_a), &shared_hash),
        AccountId::of(&identity_of(&seed_b), &shared_hash)
    );
}

/// Only the PQ half differs: the PQ key hash must be in the input.
#[test]
fn accounts_with_the_same_classical_key_and_different_pq_keys_differ() {
    let [seed_a, seed_b, _] = vector_seeds();
    let shared_identity = identity_of(&seed_a);
    assert_ne!(
        AccountId::of(
            &shared_identity,
            &IdentityPqKeyHash::of(&identity_pq_of(&seed_a))
        ),
        AccountId::of(
            &shared_identity,
            &IdentityPqKeyHash::of(&identity_pq_of(&seed_b))
        )
    );
}

/// The kind byte is none of the bytes in `LIBSIGNAL_KEY_TYPE_BYTES` of
/// `pigeon-proto` `signing_domains/registry.rs` (`0x05` Djb, `0x07` Kyber768,
/// `0x08` Kyber1024, `0x0A` ML-KEM-1024), so a PQ kind never reads as a libsignal
/// key.
#[test]
fn the_pq_key_kind_byte_is_no_libsignal_key_type() {
    assert_eq!(K_MLDSA87, 0x87);
    for libsignal_key_type in [0x05, 0x07, 0x08, 0x0A] {
        assert_ne!(K_MLDSA87, libsignal_key_type);
    }
}

/// The two hash inputs have the fixed lengths of spec section 3.13.7.
#[test]
fn the_hash_inputs_have_their_fixed_lengths() {
    assert_eq!(
        ACCOUNT_ID_PREFIX.len() + PUBLIC_KEY_LEN + 1 + PQ_KEY_HASH_LEN,
        86
    );
    assert_eq!(
        PQ_KEY_HASH_PREFIX.len() + 1 + crate::identity_pq::PQ_PUBLIC_KEY_LEN,
        2623
    );
}
