// SPDX-License-Identifier: AGPL-3.0-only
//! ADR 0001 known-answer vectors and the canonical public-key rules
//! (sections 2.4 and 2.9, spec section 3.13.7), through the public API only,
//! with real libsignal, `hkdf`, `ml-dsa` and `sha2` and no mocks. The
//! `AccountId` and temporary id values are the rows of the Python oracle
//! (`tests/vectors/account_id_v2_oracle.py`, file `account_id_v2.txt`). These
//! tests pass unchanged on every libsignal bump.

// Integration tests are separate crates, so the `allow-*-in-tests` keys of
// `clippy.toml` do not reach their helper functions (PS-111): a failed setup
// is a test failure, so panicking is the right behaviour here.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use crate::support;

use pigeon_crypto::account::{AccountId, IdentityPqKeyHash};
use pigeon_crypto::error::IdentityKeyError;
use pigeon_crypto::identity::IdentityPublicKey;
use pigeon_crypto::identity_records::linking_bundle::temporary_id::LinkingTemporaryId;
use pigeon_crypto::seed::Seed;
use proptest::prelude::*;
use sha2::{Digest, Sha256};
use support::{SEED_V1, SEED_V2, SEED_V3, from_hex, hex, identity_of};

struct Vector {
    seed: &'static [u8; 64],
    public_key: &'static str,
    /// `vector<n>.account_id`: the v2 id of both identity keys of the seed.
    account_id: &'static str,
    /// `vector<n>.temporary_id`: the classical-only formula, which only the
    /// linking temporary identity keeps.
    temporary_id: &'static str,
}

const VECTORS: [Vector; 3] = [
    Vector {
        seed: SEED_V1,
        public_key: "051d685fceea58d3ca53d94d3fb89e45f49703123e21251e7a049c61f2d9547662",
        account_id: "6db3fbae3505b94f3bdf3b918903b22553dc7a04de2e8daa9273a18de667aaef",
        temporary_id: "a0343cf19f1838335aa15e6f1830ff97c30c56bdfa0f86024c1c05508b497c0c",
    },
    Vector {
        seed: SEED_V2,
        public_key: "05f893c850039683187dcd3b07693ab58a157a537857bacab5fc38b2beb4eb1f6d",
        account_id: "51e1381c4330d923c063cabd70e0177e6cd62dcc0682e61df18744a3f56971b3",
        temporary_id: "2a205669e8c0929cba1e79f0fa0ab27910d521d73c6c50c8df589b33653ebf86",
    },
    Vector {
        seed: SEED_V3,
        public_key: "0521aa8e78fd25cbbd805c087e1ed2dd5f8011df4ed263cca0ffbd9a601339aa0a",
        account_id: "38e793fa8a025c611199cad590241c12efd38fbdca9732e217fcc2f36c5eea65",
        temporary_id: "7a79b4f23743efd95f91553fb2936635cc12b61911e5e62f6ff1d31b05b8827c",
    },
];

/// ADR 0001 section 2.9 test data.
const V1_BIT_255_SET: &str = "051d685fceea58d3ca53d94d3fb89e45f49703123e21251e7a049c61f2d95476e2";
const V1_BIT_255_SET_HASH: &str =
    "1a341f2f8320ab84d163d915fc8125b354b85608488f57d37280381c4ca32a43";
const BASE_POINT_U9: &str = "050900000000000000000000000000000000000000000000000000000000000000";
const U9_BIT_255_SET: &str = "050900000000000000000000000000000000000000000000000000000000000080";
const U9_PLUS_P: &str = "05f6ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f";
const U9_PLUS_P_HASH: &str = "aa2864aab6c1c74cf76440c9db43f6ac95d842d47c9fa538dae61ab1b27a9b52";

fn parse(text: &str) -> Result<IdentityPublicKey, IdentityKeyError> {
    IdentityPublicKey::from_serialized(&from_hex(text))
}

/// The hash of arbitrary bytes under the classical-only id definition (the
/// temporary id), bypassing the type, to show what an alias would hash to.
fn temporary_id_hash_of_raw(bytes: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(b"pigeon.account-id.v1");
    hasher.update(bytes);
    hex(&hasher.finalize())
}

/// `2^255 - 19` in little endian.
fn prime() -> [u8; 32] {
    let mut p = [0xff_u8; 32];
    p[0] = 0xed;
    p[31] = 0x7f;
    p
}

/// The 33-byte key encoding of `u + p` for a small `u`, bit 255 optionally set.
fn u_plus_p(u: u8, set_bit_255: bool) -> Vec<u8> {
    let mut coordinate = prime();
    coordinate[0] += u; // 0xed + 18 = 0xff: never carries for u < 19
    if set_bit_255 {
        coordinate[31] |= 0x80;
    }
    let mut key = vec![0x05];
    key.extend_from_slice(&coordinate);
    key
}

#[test]
fn seeds_derive_the_adr_identity_public_keys() {
    for vector in &VECTORS {
        let public = identity_of(vector.seed).public_key().expect("public key");
        assert_eq!(hex(&public.serialize()), vector.public_key);
    }
}

/// Seed, then both identity keys, then `pq_key_hash`, then the `AccountId`.
fn account_of(seed: &[u8; 64]) -> AccountId {
    let seed = Seed::from_provisioning(seed).expect("canonical test seed");
    let identity = seed
        .identity()
        .and_then(|private| private.public_key())
        .expect("public key");
    let identity_pq = seed
        .identity_pq()
        .and_then(|private| private.public_key())
        .expect("pq public key");
    AccountId::of(&identity, &IdentityPqKeyHash::of(&identity_pq))
}

#[test]
fn seeds_derive_the_adr_account_ids_through_the_whole_chain() {
    for vector in &VECTORS {
        assert_eq!(hex(account_of(vector.seed).as_bytes()), vector.account_id);
    }
}

#[test]
fn identity_public_key_accepts_vectors() {
    for vector in &VECTORS {
        let key = parse(vector.public_key).expect("honest key is canonical");
        assert_eq!(hex(&key.serialize()), vector.public_key);
        assert_eq!(
            hex(LinkingTemporaryId::of(&key).as_bytes()),
            vector.temporary_id
        );
    }
}

#[test]
fn account_ids_of_different_keys_differ() {
    let ids: Vec<AccountId> = VECTORS
        .iter()
        .map(|vector| account_of(vector.seed))
        .collect();
    assert_ne!(ids[0], ids[1]);
    assert_ne!(ids[1], ids[2]);
    assert_ne!(ids[0], ids[2]);
}

#[test]
fn identity_public_key_rejects_bad_length_and_type() {
    let v1 = from_hex(VECTORS[0].public_key);
    let mut with_trailing_byte = v1.clone();
    with_trailing_byte.push(0);
    let cases: [(&str, Vec<u8>); 5] = [
        ("empty", Vec::new()),
        ("one byte", vec![0x05]),
        ("32 bytes (no type byte)", v1[1..].to_vec()),
        (
            "34 bytes (libsignal alone accepts the trailing byte)",
            with_trailing_byte,
        ),
        ("65 bytes", vec![0x05; 65]),
    ];
    for (name, input) in cases {
        assert_eq!(
            IdentityPublicKey::from_serialized(&input).err(),
            Some(IdentityKeyError::BadLength),
            "{name}"
        );
    }
    for type_byte in [0x00_u8, 0x01, 0x04, 0x06, 0xff] {
        let mut input = v1.clone();
        input[0] = type_byte;
        assert_eq!(
            IdentityPublicKey::from_serialized(&input).err(),
            Some(IdentityKeyError::BadType),
            "type byte {type_byte:#04x}"
        );
    }
}

#[test]
fn identity_public_key_rejects_bit_255_set_on_every_vector_key() {
    for vector in &VECTORS {
        let mut input = from_hex(vector.public_key);
        input[32] |= 0x80;
        assert_eq!(
            IdentityPublicKey::from_serialized(&input).err(),
            Some(IdentityKeyError::NotCanonical),
            "seed key {}",
            vector.public_key
        );
    }
}

#[test]
fn identity_public_key_rejects_u_plus_p_for_every_small_u() {
    for u in 0..19_u8 {
        for set_bit_255 in [false, true] {
            assert_eq!(
                IdentityPublicKey::from_serialized(&u_plus_p(u, set_bit_255)).err(),
                Some(IdentityKeyError::NotCanonical),
                "u + p with u = {u}, bit 255 set = {set_bit_255}"
            );
        }
    }
}

#[test]
fn identity_public_key_rejects_the_twist_small_order_and_all_ones_encodings() {
    let mut all_ones = vec![0x05];
    all_ones.extend_from_slice(&[0xff; 32]);
    let mut p_minus_one = vec![0x05];
    let mut coordinate = prime();
    coordinate[0] -= 1;
    p_minus_one.extend_from_slice(&coordinate);
    let mut zero = vec![0x05];
    zero.extend_from_slice(&[0; 32]);
    let mut one = vec![0x05];
    one.push(1);
    one.extend_from_slice(&[0; 31]);

    for (name, input) in [
        ("all 0xff", all_ones),
        ("p - 1", p_minus_one),
        ("u = 0 (small order)", zero),
        ("u = 1 (small order)", one),
    ] {
        assert_eq!(
            IdentityPublicKey::from_serialized(&input).err(),
            Some(IdentityKeyError::NotCanonical),
            "{name}"
        );
    }
}

#[test]
fn adr_alias_vectors_behave_as_marked() {
    assert!(parse(VECTORS[0].public_key).is_ok(), "V1 key accepted");
    assert!(
        parse(BASE_POINT_U9).is_ok(),
        "u = 9 accepted: the check is about encoding"
    );
    for (name, alias) in [
        ("V1 with bit 255 set", V1_BIT_255_SET),
        ("u = 9 with bit 255 set", U9_BIT_255_SET),
        ("u = 9 + p", U9_PLUS_P),
    ] {
        assert_eq!(
            parse(alias).err(),
            Some(IdentityKeyError::NotCanonical),
            "{name} rejected as non-canonical"
        );
    }
}

/// Why the rule exists: an alias would hash to a different id. Shown on the
/// classical-only formula of the ADR test data; the `AccountId` input holds the
/// same 33 key bytes, so an alias changes it too.
#[test]
fn rejected_aliases_would_have_hashed_to_a_different_id() {
    let first_alias = from_hex(V1_BIT_255_SET);
    assert_eq!(temporary_id_hash_of_raw(&first_alias), V1_BIT_255_SET_HASH);
    assert_ne!(V1_BIT_255_SET_HASH, VECTORS[0].temporary_id);
    let base_point_alias = from_hex(U9_PLUS_P);
    assert_eq!(temporary_id_hash_of_raw(&base_point_alias), U9_PLUS_P_HASH);
}

/// Little-endian comparison `candidate < p`.
fn below_prime(candidate: &[u8; 32]) -> bool {
    for (a, b) in candidate.iter().rev().zip(prime().iter().rev()) {
        if a != b {
            return a < b;
        }
    }
    false
}

fn key_bytes(coordinate: [u8; 32]) -> Vec<u8> {
    let mut key = vec![0x05];
    key.extend_from_slice(&coordinate);
    key
}

/// 32-byte values with a bias towards the edges that matter: near `p`, below 19
/// and with bit 255 set.
fn coordinate_strategy() -> impl Strategy<Value = [u8; 32]> {
    prop_oneof![
        prop::array::uniform32(any::<u8>()),
        (0_u8..=0x1f, any::<bool>()).prop_map(|(low, high)| {
            let mut value = prime();
            value[0] = 0xed_u8.wrapping_add(low);
            if high {
                value[31] |= 0x80;
            }
            value
        }),
        (0_u8..40).prop_map(|low| {
            let mut value = [0_u8; 32];
            value[0] = low;
            value
        }),
    ]
}

proptest! {
    #![proptest_config(ProptestConfig {
        failure_persistence: None,
        ..ProptestConfig::default()
    })]

    /// Whatever is accepted is in the canonical encoding and is the only
    /// accepted encoding of its point through the two known aliases.
    #[test]
    fn identity_public_key_one_value_one_encoding(coordinate in coordinate_strategy()) {
        if let Ok(key) = IdentityPublicKey::from_serialized(&key_bytes(coordinate)) {
            prop_assert_eq!(key.serialize().to_vec(), key_bytes(coordinate));
            prop_assert_eq!(coordinate[31] & 0x80, 0, "bit 255 is clear");
            prop_assert!(below_prime(&coordinate), "u < p");
            let mut aliased = coordinate;
            aliased[31] |= 0x80;
            prop_assert_eq!(
                IdentityPublicKey::from_serialized(&key_bytes(aliased)).err(),
                Some(IdentityKeyError::NotCanonical)
            );
        }
    }
}
