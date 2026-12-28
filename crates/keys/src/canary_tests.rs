// SPDX-License-Identifier: AGPL-3.0-only
//! Canaries on libsignal's key handling (ADR 0001 sections 2.6 and 2.9). They name
//! libsignal's key types as the oracle, so they live in the key adapter.
//!
//! If upstream ever changes one of these facts, the ADR is revisited. The
//! canonical validation stays either way.

use libsignal_protocol::{IdentityKeyPair, PrivateKey, PublicKey, SignalProtocolError, kem};
use proptest::prelude::*;
use rand09::{CryptoRng, RngCore};

use crate::curve::CurvePublicKey;
use crate::error::PublicKeyError;
use crate::kem::{KEM_SECRET_KEY_LEN, KemPublicKey, KemSecretKey, encapsulate};
use pigeon_crypto_primitives::random::AbortingRng;

#[test]
fn libsignal_hazards_are_still_true() {
    fn assert_copy<T: Copy>() {}
    assert_copy::<PrivateKey>();
    assert_copy::<IdentityKeyPair>();
}

/// libsignal reads the alias, tolerates trailing bytes and verifies one `XEdDSA`
/// signature under both encodings.
#[test]
fn libsignal_accepts_noncanonical_keys_still_true() {
    let private = PrivateKey::deserialize(&[0x2a; 32]).expect("32 bytes");
    let public = private.public_key().expect("public key");
    let canonical = public.serialize();
    let mut alias = canonical.to_vec();
    alias[32] |= 0x80;
    let mut trailing = canonical.to_vec();
    trailing.push(0);

    assert!(PublicKey::deserialize(&alias).is_ok(), "alias is read");
    assert!(
        PublicKey::deserialize(&trailing).is_ok(),
        "trailing byte tolerated"
    );

    let message = b"canary";
    let signature = private
        .calculate_signature(message, &mut AbortingRng)
        .expect("sign");
    let alias_key = PublicKey::deserialize(&alias).expect("alias");
    assert!(public.verify_signature(message, &signature));
    assert!(
        alias_key.verify_signature(message, &signature),
        "same signature, both encodings"
    );
}

proptest! {
    #![proptest_config(ProptestConfig {
        failure_persistence: None,
        ..ProptestConfig::default()
    })]

    /// Every honest key (a base-point multiple) is accepted, and its bit-255
    /// alias is not, so the generator of the one-value-one-encoding property of
    /// `pigeon-crypto`'s `tests/it/identity_vectors.rs` is not vacuous.
    #[test]
    fn every_honest_key_is_accepted_and_its_alias_is_not(scalar in prop::array::uniform32(any::<u8>())) {
        let private = PrivateKey::deserialize(&scalar).expect("32 bytes");
        let public = private.public_key().expect("public key").serialize();
        prop_assert!(CurvePublicKey::from_serialized(&public).is_ok());
        let mut aliased = public.to_vec();
        aliased[32] |= 0x80;
        prop_assert_eq!(
            CurvePublicKey::from_serialized(&aliased).err(),
            Some(PublicKeyError::NotCanonical)
        );
    }
}

/// The shadow of the secret-key type check (`KemSecretKey::from_serialized`):
/// an ML-KEM-1024 secret key whose type byte alone is edited to the round-3
/// `0x08` is read by libsignal as a `Kyber1024` key, and libsignal refuses to
/// decapsulate an ML-KEM-1024 ciphertext with it. If a pin bump makes this
/// decapsulation work, the type check becomes the only refusal of such a key
/// and the ADR 0001 section 2.8 [A6] entry is revisited.
#[test]
fn libsignal_refuses_a_cross_type_decapsulation() {
    let mut rng = AbortingRng;
    let pair = kem::KeyPair::generate(kem::KeyType::MLKEM1024, &mut rng);
    let (_, ciphertext) = pair.public_key.encapsulate(&mut rng).expect("encapsulates");
    assert_eq!(ciphertext[0], 0x0A);
    let mut edited = pair.secret_key.serialize().to_vec();
    edited[0] = 0x08;
    let kyber1024 = kem::SecretKey::deserialize(&edited).expect("libsignal reads a 0x08 key");
    assert!(matches!(
        kyber1024.decapsulate(&ciphertext),
        Err(SignalProtocolError::WrongKEMKeyType(0x0A, 0x08))
    ));
}

// ML-KEM-1024 against the NIST ACVP vectors (ADR 0012 section 4 card PQ-15, ADR
// 0001 section 2.8 [A6]), through libsignal's `kem` API at the pin: a pin bump
// that changes the key generation, the encapsulation or the decapsulation of
// key type `0x0A` fails here. The files are cut from ACVP-Server commit
// `975de31e` by `tests/vectors/ml_kem_1024/cut_acvp.py`, which checks the
// SHA-256 of its two inputs.

use crate::kem_acvp_vectors::{ACVP_DECAP, ACVP_DK_CHECK, ACVP_EK_CHECK, ACVP_ENCAP, ACVP_KEYGEN};

/// The libsignal type byte of ML-KEM-1024, written out so the vectors do not
/// depend on the constant under test.
const MLKEM1024_TYPE: u8 = 0x0A;

pub(crate) fn unhex(text: &str) -> Vec<u8> {
    assert!(text.len().is_multiple_of(2), "odd hex length");
    (0..text.len())
        .step_by(2)
        .map(|at| u8::from_str_radix(&text[at..at + 2], 16).expect("hex"))
        .collect()
}

/// The rows of a vector file, each with exactly `fields` fields.
pub(crate) fn acvp_rows(file: &str, fields: usize, cases: usize) -> Vec<Vec<&str>> {
    let rows: Vec<Vec<&str>> = file.lines().map(|line| line.split(' ').collect()).collect();
    assert_eq!(rows.len(), cases, "case count");
    for row in &rows {
        assert_eq!(row.len(), fields, "tcId {}", row[0]);
    }
    rows
}

/// `0x0A` followed by `bytes`: libsignal's serialized form of an ACVP key or
/// ciphertext.
fn typed(bytes: &str) -> Vec<u8> {
    let mut out = vec![MLKEM1024_TYPE];
    out.extend_from_slice(&unhex(bytes));
    out
}

/// The ACVP randomness of one libsignal call, in the form libsignal draws it.
///
/// libsignal's `mlkem1024.rs` (`b2a5c30`) draws `d || z` (64 bytes, key
/// generation) or `m` (32 bytes, encapsulation) with `rand` 0.9.5
/// `Rng::random::<[u8; N]>()`. That samples the array element by element
/// (`distr/other.rs`, `array::from_fn`) and each `u8` as the low byte of one
/// `next_u32` (`distr/integer.rs`). So each `next_u32` returns the next ACVP
/// byte, any other draw panics, and [`Self::assert_used_up`] checks that every
/// byte was drawn exactly once. A wrong mapping makes the expected `ek`, `c` or
/// `K` differ: the test fails, it cannot pass by mistake. This is the standard
/// known-answer interface, not a replacement generator: it lives in this test
/// module only and holds nothing but the published ACVP inputs.
struct AcvpRandomness {
    bytes: Vec<u8>,
    drawn: usize,
}

impl AcvpRandomness {
    fn of(bytes: Vec<u8>) -> Self {
        Self { bytes, drawn: 0 }
    }

    fn assert_used_up(&self) {
        assert_eq!(self.drawn, self.bytes.len(), "every ACVP byte drawn once");
    }
}

impl RngCore for AcvpRandomness {
    fn next_u32(&mut self) -> u32 {
        let byte = *self
            .bytes
            .get(self.drawn)
            .expect("libsignal drew more than the ACVP randomness");
        self.drawn += 1;
        u32::from(byte)
    }

    fn next_u64(&mut self) -> u64 {
        panic!("libsignal draws the ACVP randomness with next_u32 only")
    }

    fn fill_bytes(&mut self, _destination: &mut [u8]) {
        panic!("libsignal draws the ACVP randomness with next_u32 only")
    }
}

impl CryptoRng for AcvpRandomness {}

/// Key generation (FIPS 203 algorithm 19): `d` and `z` give `ek` and `dk`, and the
/// adapter accepts the pair.
#[test]
fn every_acvp_keygen_case_gives_the_expected_mlkem1024_keys() {
    for case in acvp_rows(ACVP_KEYGEN, 5, 25) {
        let mut randomness = AcvpRandomness::of([unhex(case[1]), unhex(case[2])].concat());
        let pair = kem::KeyPair::generate(kem::KeyType::MLKEM1024, &mut randomness);
        randomness.assert_used_up();
        let public = pair.public_key.serialize();
        let secret = pair.secret_key.serialize();
        assert_eq!(
            public.as_ref(),
            typed(case[3]).as_slice(),
            "tcId {}: ek",
            case[0]
        );
        assert_eq!(
            secret.as_ref(),
            typed(case[4]).as_slice(),
            "tcId {}: dk",
            case[0]
        );
        let public = KemPublicKey::from_serialized(&public).expect("the adapter reads ek");
        let secret = <[u8; KEM_SECRET_KEY_LEN]>::try_from(secret.as_ref()).expect("length");
        assert!(
            KemSecretKey::from_serialized(&secret, &public, &mut AbortingRng).is_some(),
            "tcId {}: the adapter reads dk beside ek",
            case[0]
        );
    }
}

/// Encapsulation (FIPS 203 algorithm 20): `ek` and `m` give `c` and `K`.
#[test]
fn every_acvp_encapsulation_case_gives_the_expected_ciphertext_and_secret() {
    for case in acvp_rows(ACVP_ENCAP, 5, 25) {
        let public = kem::PublicKey::deserialize(&typed(case[1])).expect("ek");
        let mut randomness = AcvpRandomness::of(unhex(case[2]));
        let (secret, ciphertext) = public.encapsulate(&mut randomness).expect("encapsulates");
        randomness.assert_used_up();
        assert_eq!(
            ciphertext.as_ref(),
            typed(case[3]).as_slice(),
            "tcId {}: c",
            case[0]
        );
        assert_eq!(
            secret.as_ref(),
            unhex(case[4]).as_slice(),
            "tcId {}: K",
            case[0]
        );
    }
}

/// The adapter's own encapsulation gives the ACVP values too: `c` without
/// libsignal's type byte, `K` behind the comparison, and the 32 bytes of `m` are
/// all it draws.
#[test]
fn every_acvp_encapsulation_case_holds_for_the_encapsulation_of_the_adapter() {
    for case in acvp_rows(ACVP_ENCAP, 5, 25) {
        let public = KemPublicKey::from_serialized(&typed(case[1])).expect("ek");
        let mut randomness = AcvpRandomness::of(unhex(case[2]));
        let (ciphertext, secret) =
            encapsulate(&public, &mut randomness).expect("the adapter encapsulates");
        randomness.assert_used_up();
        assert_eq!(
            ciphertext.as_slice(),
            unhex(case[3]).as_slice(),
            "tcId {}: c",
            case[0]
        );
        assert!(secret.matches(&unhex(case[4])), "tcId {}: K", case[0]);
    }
}

/// Decapsulation (FIPS 203 algorithm 21), valid and modified ciphertexts: a
/// modified one gives the implicit-rejection secret `J(z || c)`, never an
/// error.
#[test]
fn every_acvp_decapsulation_case_gives_the_expected_secret_with_implicit_rejection() {
    let rows = acvp_rows(ACVP_DECAP, 5, 10);
    assert!(
        rows.iter().any(|case| case[1] == "0"),
        "a modified ciphertext"
    );
    assert!(rows.iter().any(|case| case[1] == "1"), "a valid ciphertext");
    for case in rows {
        let secret = kem::SecretKey::deserialize(&typed(case[2])).expect("dk");
        let shared = secret
            .decapsulate(&typed(case[3]).into_boxed_slice())
            .expect("decapsulates");
        assert_eq!(
            shared.as_ref(),
            unhex(case[4]).as_slice(),
            "tcId {}: K",
            case[0]
        );
    }
}

/// The encapsulation key check of FIPS 203 section 7.2 is the adapter's own
/// coefficient rule: the ACVP keys with a coefficient of `q` or more are
/// refused, the others accepted.
#[test]
fn every_acvp_encapsulation_key_check_case_is_judged_as_expected_by_the_adapter() {
    let rows = acvp_rows(ACVP_EK_CHECK, 3, 10);
    assert!(rows.iter().any(|case| case[1] == "0"), "a refused key");
    for case in rows {
        let accepted = KemPublicKey::from_serialized(&typed(case[2])).is_ok();
        assert_eq!(accepted, case[1] == "1", "tcId {}", case[0]);
    }
}

/// The decapsulation key check of FIPS 203 section 7.3 (the `H(ek)` inside
/// `dk`): the adapter's round trip refuses the ACVP keys with a modified hash.
#[test]
fn every_acvp_decapsulation_key_check_case_is_judged_as_expected_by_the_adapter() {
    let rows = acvp_rows(ACVP_DK_CHECK, 4, 10);
    assert!(rows.iter().any(|case| case[1] == "0"), "a refused key");
    for case in rows {
        let public = KemPublicKey::from_serialized(&typed(case[2])).expect("ek");
        let secret = <[u8; KEM_SECRET_KEY_LEN]>::try_from(typed(case[3])).expect("length");
        let accepted = KemSecretKey::from_serialized(&secret, &public, &mut AbortingRng).is_some();
        assert_eq!(accepted, case[1] == "1", "tcId {}", case[0]);
    }
}
