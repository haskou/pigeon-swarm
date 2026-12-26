// SPDX-License-Identifier: AGPL-3.0-only
//! ML-DSA-87 against the NIST ACVP vectors and OpenSSL (ADR 0012 section 2.8
//! condition 8), the one-shot randomness (condition 4), the length checks
//! (condition 5) and the zeroize features (condition 3).
//!
//! The ACVP sigGen cases carry an expanded 4 896-byte secret key and no seed;
//! building a signer from it needs `ExpandedSigningKey::from_expanded`, which
//! condition 6 forbids in every target of this crate (`clippy.toml`, no
//! suppression). So the hedged sigGen group is run through the verifier here,
//! and the signing path with a given `rnd` is checked against OpenSSL's
//! hedged signatures with a fixed `test-entropy` (`openssl_frozen.txt`).

use std::cell::Cell;

use pigeon_proto::identity_records::{DEVICE_LIST_DOMAIN, IDENTITY_DOC_DOMAIN};

use super::*;
use crate::seed::Seed;
use crate::test_support::{assert_wiped_on_drop, assert_zeroize_on_drop};

thread_local! {
    /// How many times [`verify_with`] ran on this thread: lets the dual-signature
    /// tests prove that ML-DSA-87 is skipped when the classical signature
    /// fails (ADR 0014 section 2.5 step 5). A count of real verifications,
    /// not a replacement for one.
    pub(crate) static VERIFY_CALLS: Cell<usize> = const { Cell::new(0) };
}

const KEYGEN: &str = include_str!("../../tests/vectors/ml_dsa_87/acvp_keygen.txt");
const SIGVER: &str = include_str!("../../tests/vectors/ml_dsa_87/acvp_sigver.txt");
const SIGGEN: &str = include_str!("../../tests/vectors/ml_dsa_87/acvp_siggen_hedged.txt");
const FROZEN: &str = include_str!("../../tests/vectors/ml_dsa_87/openssl_frozen.txt");

fn unhex(text: &str) -> Vec<u8> {
    if text == "-" {
        return Vec::new();
    }
    (0..text.len())
        .step_by(2)
        .map(|at| u8::from_str_radix(&text[at..at + 2], 16).expect("hex"))
        .collect()
}

fn rows(file: &str, fields: usize) -> Vec<Vec<&str>> {
    let rows: Vec<Vec<&str>> = file.lines().map(|line| line.split(' ').collect()).collect();
    assert!(!rows.is_empty(), "empty vector file");
    for row in &rows {
        assert_eq!(row.len(), fields, "row {}", row[0]);
    }
    rows
}

fn frozen(key: &str) -> Vec<u8> {
    let prefix = format!("{key} = ");
    let mut found = FROZEN.lines().filter_map(|line| line.strip_prefix(&prefix));
    let value = found.next().unwrap_or_else(|| panic!("no row {key}"));
    assert!(found.next().is_none(), "row {key} twice");
    unhex(value)
}

/// The record domains of the frozen signatures, read from the vector file
/// (the domains are registered strings defined by the record card, not here).
fn frozen_domains() -> Vec<String> {
    let domains: Vec<String> = FROZEN
        .lines()
        .filter_map(|line| line.strip_prefix("sig."))
        .map(|rest| rest.split(" = ").next().expect("key").to_owned())
        .collect();
    assert_eq!(
        domains.len(),
        4,
        "one frozen signature per dual-signed domain"
    );
    domains
}

fn kat_seed() -> Seed {
    Seed::from_provisioning(b"0123456789abcdefghijklmnopqrstuvwxyz0123456789abcdefghijklmnopqr")
        .expect("canonical")
}

/// The serialized identity public key of [`kat_seed`].
fn kat_identity_key() -> [u8; PUBLIC_KEY_LEN] {
    kat_seed()
        .identity()
        .expect("identity")
        .public_key()
        .expect("public")
        .serialize()
}

#[test]
fn every_acvp_keygen_case_gives_the_expected_public_key() {
    let cases = rows(KEYGEN, 3);
    assert_eq!(cases.len(), 25);
    // The vectors know no identity key; the tag only pairs the key for a signer.
    let tag = kat_identity_key();
    for case in cases {
        let xi: [u8; 32] = unhex(case[1]).try_into().expect("32-byte seed");
        let public_key = IdentityPqKey::from_xi(xi, tag)
            .expect("key")
            .public_key()
            .expect("public key");
        assert_eq!(
            public_key.as_bytes().as_slice(),
            unhex(case[2]),
            "tcId {}",
            case[0]
        );
    }
}

#[test]
fn every_acvp_sigver_case_of_the_external_pure_group_is_judged_as_expected() {
    let cases = rows(SIGVER, 6);
    assert_eq!(cases.len(), 15);
    for case in cases {
        let key = IdentityPqPublicKey::from_bytes(&unhex(case[2])).expect("2592 bytes");
        let verdict = verify_with(&key, &unhex(case[3]), &unhex(case[4]), &unhex(case[5]));
        assert_eq!(verdict, case[1] == "1", "tcId {}", case[0]);
    }
}

#[test]
fn every_acvp_siggen_hedged_signature_verifies_and_a_changed_one_does_not() {
    let cases = rows(SIGGEN, 6);
    assert_eq!(cases.len(), 15);
    for case in cases {
        let key = IdentityPqPublicKey::from_bytes(&unhex(case[1])).expect("2592 bytes");
        let (message, context, signature) = (unhex(case[2]), unhex(case[3]), unhex(case[5]));
        assert_eq!(unhex(case[4]).len(), 32, "tcId {}: rnd", case[0]);
        assert!(
            verify_with(&key, &message, &context, &signature),
            "tcId {}",
            case[0]
        );
        let mut changed = signature.clone();
        changed[100] ^= 0x01;
        assert!(
            !verify_with(&key, &message, &context, &changed),
            "tcId {}",
            case[0]
        );
    }
}

/// ADR 0012 PQ-13 criterion 1: the key derived under `pigeon.identity-pq.v2`
/// equals OpenSSL's key from the same ξ (ξ itself computed by `openssl kdf`).
#[test]
fn the_identity_pq_key_from_the_seed_matches_openssl() {
    let key = kat_seed().identity_pq().expect("derive");
    assert_eq!(key.xi.expose().as_slice(), frozen("xi"));
    assert_eq!(
        key.public_key().expect("key").as_bytes().as_slice(),
        frozen("pk")
    );
}

/// The ML-DSA-87 key of each ADR 0001 section 2.4 vector seed, ξ and public
/// key, equals OpenSSL's (`openssl_frozen.sh`, rows `vector<n>.*`). The seeds
/// come from the test mothers; the expected bytes only from the OpenSSL file.
#[test]
fn the_ml_dsa_87_key_of_each_vector_seed_matches_openssl() {
    let seeds = [
        crate::mothers::seed_a(),
        crate::mothers::seed_b(),
        crate::mothers::seed_c(),
    ];
    for (index, seed) in seeds.into_iter().enumerate() {
        let vector = index + 1;
        let key = seed.expect("vector seed").identity_pq().expect("derive");
        assert_eq!(
            key.xi.expose().as_slice(),
            frozen(&format!("vector{vector}.xi")),
            "vector {vector}: xi"
        );
        assert_eq!(
            key.public_key().expect("key").as_bytes().as_slice(),
            frozen(&format!("vector{vector}.pk")),
            "vector {vector}: public key"
        );
    }
}

/// The ML-DSA-87 expansion of ξ written out with `ml-dsa`'s own builders,
/// beside the module's code path: what the kept public key must equal.
fn recomputed_public_key(key: &IdentityPqKey) -> Vec<u8> {
    let xi: &B32 = key.xi.expose().as_slice().try_into().expect("32 bytes");
    <SigningKey<MlDsa87> as KeyInit>::new(xi)
        .expanded_key()
        .verifying_key()
        .encode()
        .to_vec()
}

/// The public key is computed once when the key is built and kept beside ξ;
/// for the KAT seed and each vector seed it equals a recompute through
/// `ml-dsa`, and every call returns those same bytes.
#[test]
fn the_kept_public_key_equals_a_recompute_through_ml_dsa() {
    let seeds = [
        kat_seed(),
        crate::mothers::seed_a().expect("vector seed"),
        crate::mothers::seed_b().expect("vector seed"),
        crate::mothers::seed_c().expect("vector seed"),
    ];
    for (index, seed) in seeds.into_iter().enumerate() {
        let key = seed.identity_pq().expect("derive");
        let recomputed = recomputed_public_key(&key);
        assert_eq!(recomputed.len(), PQ_PUBLIC_KEY_LEN, "seed {index}");
        assert_eq!(
            key.public_key.as_bytes().as_slice(),
            recomputed.as_slice(),
            "seed {index}: kept field"
        );
        for call in 0..2 {
            assert_eq!(
                key.public_key().expect("key").as_bytes().as_slice(),
                recomputed.as_slice(),
                "seed {index}: call {call}"
            );
        }
    }
}

/// A key built from a given ξ keeps the public key of that ξ, not of another
/// one: two ACVP seeds give two different kept keys, each its own recompute.
#[test]
fn a_key_from_a_given_xi_keeps_the_public_key_of_that_xi() {
    let tag = kat_identity_key();
    let first = IdentityPqKey::from_xi([1; XI_LEN], tag).expect("key");
    let second = IdentityPqKey::from_xi([2; XI_LEN], tag).expect("key");
    assert_ne!(first.public_key, second.public_key);
    assert_eq!(
        first.public_key.as_bytes().as_slice(),
        recomputed_public_key(&first)
    );
    assert_eq!(
        second.public_key.as_bytes().as_slice(),
        recomputed_public_key(&second)
    );
}

/// Condition 8: one frozen hedged signature per domain, made by OpenSSL with
/// the same `rnd`; our `sign_randomized` through the one-shot block gives the
/// same bytes, and each verifies only under its own domain as context.
#[test]
fn the_signing_path_matches_openssl_for_every_record_domain() {
    let key = kat_seed().identity_pq().expect("derive");
    let public_key = key.public_key().expect("key");
    let rnd: [u8; 32] = frozen("rnd").try_into().expect("32 bytes");
    let fields = frozen("fields");
    let domains = frozen_domains();
    for domain in &domains {
        let message = [domain.as_bytes(), &fields].concat();
        let signature = key
            .sign_with(&message, domain.as_bytes(), OneShotBlock::given(rnd))
            .expect("sign");
        assert_eq!(
            signature.as_slice(),
            frozen(&format!("sig.{domain}")),
            "{domain}"
        );
        for other in &domains {
            assert_eq!(
                verify_with(
                    &public_key,
                    &message,
                    other.as_bytes(),
                    signature.as_slice()
                ),
                other == domain,
                "{domain} under {other}"
            );
        }
        assert!(
            !verify_with(&public_key, &message, b"", signature.as_slice()),
            "empty context"
        );
    }
}

#[test]
fn fresh_signatures_differ_and_verify() {
    let key = kat_seed().identity_pq().expect("derive");
    let public_key = key.public_key().expect("key");
    let first = key.sign(IDENTITY_DOC_DOMAIN, b"message").expect("sign");
    let second = key.sign(IDENTITY_DOC_DOMAIN, b"message").expect("sign");
    assert_ne!(first, second, "rnd is fresh per signature");
    assert!(verify(
        &public_key,
        IDENTITY_DOC_DOMAIN,
        b"message",
        first.as_slice()
    ));
    assert!(verify(
        &public_key,
        IDENTITY_DOC_DOMAIN,
        b"message",
        second.as_slice()
    ));
}

/// Condition 4: the one-shot block refuses integer requests and wrong sizes.
#[test]
fn the_one_shot_block_refuses_integer_requests_and_wrong_sizes() {
    let mut block = OneShotBlock::given([7; 32]);
    assert_eq!(block.try_next_u32(), Err(OneShotRefused));
    assert_eq!(block.try_next_u64(), Err(OneShotRefused));
    let mut short = [0_u8; 16];
    assert_eq!(block.try_fill_bytes(&mut short), Err(OneShotRefused));
}

/// Condition 4: exactly one 32-byte block, then nothing.
#[test]
fn the_one_shot_block_serves_one_32_byte_request() {
    let mut block = OneShotBlock::given([7; 32]);
    let mut out = [0_u8; 32];
    assert_eq!(block.try_fill_bytes(&mut out), Ok(()));
    assert_eq!(out, [7; 32]);
    assert_eq!(
        block.try_fill_bytes(&mut out),
        Err(OneShotRefused),
        "used up"
    );
}

#[test]
fn a_signer_without_randomness_fails_cleanly() {
    let key = kat_seed().identity_pq().expect("derive");
    assert_eq!(
        key.sign_with(b"m", b"c", OneShotBlock(None)).err(),
        Some(CryptoError::Internal)
    );
}

/// FIPS 204 allows a context of 255 bytes at most, and `ml-dsa` keeps that rule
/// on both sides. No signing domain is longer.
#[test]
fn a_context_over_255_bytes_is_refused_on_both_sides() {
    let key = kat_seed().identity_pq().expect("derive");
    let sign = |context: &[u8]| key.sign_with(b"m", context, OneShotBlock::drawn());
    let long = [b'a'; 256];
    assert_eq!(sign(&long).err(), Some(CryptoError::Internal));
    let public_key = key.public_key().expect("key");
    let signature = sign(&long[..255]).expect("255 is the limit");
    assert!(verify_with(
        &public_key,
        b"m",
        &long[..255],
        signature.as_slice()
    ));
    assert!(!verify_with(&public_key, b"m", &long, signature.as_slice()));
}

/// The typed signer and verifier use the domain as the message prefix and as the
/// FIPS 204 context.
#[test]
fn the_domain_is_the_message_prefix_and_the_context() {
    let key = kat_seed().identity_pq().expect("derive");
    let public_key = key.public_key().expect("key");
    let domain = IDENTITY_DOC_DOMAIN.as_bytes();
    let message = [domain, b"fields"].concat();
    let typed = key.sign(IDENTITY_DOC_DOMAIN, b"fields").expect("sign");
    assert!(verify_with(&public_key, &message, domain, typed.as_slice()));
    let raw = key
        .sign_with(&message, domain, OneShotBlock::drawn())
        .expect("sign");
    assert!(verify(
        &public_key,
        IDENTITY_DOC_DOMAIN,
        b"fields",
        raw.as_slice()
    ));
    for (other_message, other_context) in [
        (&message[..], DEVICE_LIST_DOMAIN.as_bytes()),
        (b"fields", domain),
    ] {
        let other = key
            .sign_with(other_message, other_context, OneShotBlock::drawn())
            .expect("sign");
        assert!(!verify(
            &public_key,
            IDENTITY_DOC_DOMAIN,
            b"fields",
            other.as_slice()
        ));
    }
}

/// Condition 5: a signature of the wrong length is `false`, never a panic.
#[test]
fn signatures_of_the_wrong_length_or_all_one_value_are_refused() {
    let key = kat_seed().identity_pq().expect("derive");
    let public_key = key.public_key().expect("key");
    let signature = key.sign(IDENTITY_DOC_DOMAIN, b"m").expect("sign");
    for bad in [
        Vec::new(),
        signature[..PQ_SIGNATURE_LEN - 1].to_vec(),
        [signature.as_slice(), &[0]].concat(),
        signature[..ML_DSA_65_SIGNATURE_LEN].to_vec(),
        vec![0xff; PQ_SIGNATURE_LEN],
        vec![0x00; PQ_SIGNATURE_LEN],
    ] {
        assert!(
            !verify(&public_key, IDENTITY_DOC_DOMAIN, b"m", &bad),
            "{} bytes",
            bad.len()
        );
    }
}

/// The encoded hint h closes the signature: ω + k bytes, with ω = 75 and k = 8
/// for ML-DSA-87 (FIPS 204, table 2 and `HintBitPack`).
const HINT_ENCODING_LEN: usize = 75 + 8;

#[test]
fn a_garbage_hint_section_is_refused() {
    let key = kat_seed().identity_pq().expect("derive");
    let public_key = key.public_key().expect("key");
    let mut garbage_hint = key.sign(IDENTITY_DOC_DOMAIN, b"m").expect("sign").to_vec();
    for byte in garbage_hint
        .iter_mut()
        .skip(PQ_SIGNATURE_LEN - HINT_ENCODING_LEN)
    {
        *byte = 0xff;
    }
    assert!(!verify(
        &public_key,
        IDENTITY_DOC_DOMAIN,
        b"m",
        &garbage_hint
    ));
}

/// The ML-DSA-65 lengths (FIPS 204, table 2): the parameter set the identity
/// key left, with no path kept (spec section 3.13.2).
const ML_DSA_65_PUBLIC_KEY_LEN: usize = 1952;
const ML_DSA_65_SIGNATURE_LEN: usize = 3309;

#[test]
fn keys_of_the_wrong_length_are_refused() {
    for bad_key in [
        0,
        PQ_PUBLIC_KEY_LEN - 1,
        PQ_PUBLIC_KEY_LEN + 1,
        ML_DSA_65_PUBLIC_KEY_LEN,
    ] {
        assert!(
            IdentityPqPublicKey::from_bytes(&vec![1; bad_key]).is_err(),
            "{bad_key}"
        );
    }
}

#[test]
fn an_all_ff_key_decodes_but_verifies_nothing() {
    let key = kat_seed().identity_pq().expect("derive");
    let signature = key.sign(IDENTITY_DOC_DOMAIN, b"m").expect("sign");
    let all_ff = IdentityPqPublicKey::from_bytes(&[0xff; PQ_PUBLIC_KEY_LEN]).expect("length");
    assert!(!verify(
        &all_ff,
        IDENTITY_DOC_DOMAIN,
        b"m",
        signature.as_slice()
    ));
}

/// Condition 3: the wrapper's marker is bound to its field type, and the
/// `zeroize` features of `ml-dsa` and `shake` are on: these `ZeroizeOnDrop`
/// impls exist only under the same `cfg(feature = "zeroize")` as the wiping
/// `Drop` bodies (read in `ml-dsa` 0.1.1 `signing.rs` and `shake` 0.1.0
/// `src/lib.rs`; the pin-bump line of ADR 0001 section 2.8 re-reads them).
#[test]
fn the_wrapper_and_the_zeroize_features_of_ml_dsa_and_shake_are_on() {
    const _: fn(IdentityPqKey) -> Secret<[u8; XI_LEN]> =
        |IdentityPqKey {
             xi,
             paired_identity_key: _,
             public_key: _,
         }| xi;
    assert_zeroize_on_drop::<IdentityPqKey>();
    assert_zeroize_on_drop::<ml_dsa::SigningKey<MlDsa87>>();
    assert_zeroize_on_drop::<ml_dsa::ExpandedSigningKey<MlDsa87>>();
    assert_zeroize_on_drop::<shake::Shake256>();
    // ξ is one pointer wide (`pigeon-crypto-base` pins the width of `Secret`):
    // its 32 bytes live in the locked block, not in the struct next to the
    // public tag; the kept public key is one heap pointer.
    assert_eq!(size_of::<IdentityPqPublicKey>(), size_of::<usize>());
    assert_eq!(
        size_of::<IdentityPqKey>(),
        (2 * size_of::<usize>() + PUBLIC_KEY_LEN).next_multiple_of(align_of::<usize>())
    );
}

/// The marker `ZeroizeOnDrop for IdentityPqKey` is hand-written, so this test
/// binds it to the real fields: the destructuring names
/// every field, so a new field or a changed field type fails to compile; ξ
/// must be a `Secret<[u8; 32]>` that wipes itself; the tag is the public
/// 33-byte identity key of the same seed and the kept key is the public
/// ML-DSA-87 key of ξ, so neither holds a secret.
#[test]
fn the_pq_key_secret_field_zeroizes_on_drop() {
    let key = kat_seed().identity_pq().expect("derive");
    let IdentityPqKey {
        xi,
        paired_identity_key,
        public_key,
    } = &key;
    assert_wiped_on_drop(xi);
    let _: &Secret<[u8; XI_LEN]> = xi;
    let tag: &[u8; PUBLIC_KEY_LEN] = paired_identity_key;
    assert_eq!(*tag, kat_identity_key());
    let kept: &IdentityPqPublicKey = public_key;
    assert_eq!(kept.as_bytes().as_slice(), frozen("pk"));
}

/// The printout names the length and carries no key byte.
#[test]
fn debug_of_a_public_key_shows_only_its_length() {
    let public_key = kat_seed()
        .identity_pq()
        .expect("key")
        .public_key()
        .expect("public key");
    let printed = format!("{public_key:?}");
    assert_eq!(printed, "IdentityPqPublicKey { len: 2592 }");
    let leading_hex = public_key.as_bytes()[..8]
        .iter()
        .fold(String::new(), |hex, byte| hex + &format!("{byte:02x}"));
    assert!(!printed.contains(&leading_hex));
}

/// Canonical form of the public key (FIPS 204 `pkEncode`): ρ is 32 free bytes
/// and t1 is 8 × 256 coefficients of 10 bits, every value valid, so each
/// 2 592-byte string is the one encoding of one key and the exact length is
/// the whole check.
mod canonical_public_key {
    use proptest::prelude::*;
    use proptest::test_runner::Config;

    use super::*;

    fn config() -> Config {
        // No regression files in the source tree (a mutant must not write one).
        Config {
            failure_persistence: None,
            ..Config::default()
        }
    }

    proptest! {
        #![proptest_config(config())]

        #[test]
        fn every_2592_byte_string_round_trips_as_an_ml_dsa_87_public_key(
            bytes in proptest::collection::vec(any::<u8>(), PQ_PUBLIC_KEY_LEN)
        ) {
            let key = IdentityPqPublicKey::from_bytes(&bytes).expect("exact length");
            let decoded = key.decode().expect("every string of this length decodes");
            let encoded = decoded.encode();
            prop_assert_eq!(encoded.as_slice(), bytes.as_slice());
        }
    }
}
