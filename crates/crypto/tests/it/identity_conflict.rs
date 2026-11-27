// SPDX-License-Identifier: AGPL-3.0-only
//! The proof of an identity conflict through the public API (ADR 0012 section
//! 2.8, "Proof of an identity conflict"; ADR 0011 section 2.6, "Proof of an
//! identity conflict"): it never runs an ML-DSA-87 check, a refusal before the
//! signature costs no `XEdDSA` check, a non-canonical identity key is refused
//! before anything is hashed, and no mutation of a conflicting record panics or
//! proves anything unless it leaves the classical signature and everything it
//! covers intact.
//!
//! The counts come from `pigeon_crypto::work_count` (`test-support`, through the
//! crate's self dev-dependency). The `it` binary shares lazy caches across
//! modules, so every count is reset right before the call it measures.

// Integration tests are separate crates, so the `allow-*-in-tests` keys of
// `clippy.toml` do not reach their helper functions: a failed setup is a test
// failure, so panicking is the right behaviour here.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use crate::support;

use std::ops::Range;
use std::sync::OnceLock;

use pigeon_crypto::identity_pq::IdentityPqKey;
use pigeon_crypto::identity_records::identity_conflict::IdentityConflict;
use pigeon_crypto::identity_records::identity_conflict::error::IdentityConflictError;
use pigeon_crypto::identity_records::{AccountKeys, RecordSigner};
use pigeon_crypto::seed::Seed;
use pigeon_crypto::work_count::{self, NO_WORK, WorkCounts};
use pigeon_proto::identity_records::{IdentityDoc, MAX_RECORD_BYTES, RecordSignature, Signed};
use proptest::prelude::*;
use support::{SEED_V1, SEED_V2};

/// The pinned account (`SEED_V1`), one conflicting `IdentityDoc` of it signed
/// by its identity key with the PQ key of `SEED_V2`, and where in the encoded
/// record the ML-DSA-87 signature sits. Built once: it costs an ML-DSA-87
/// signature.
struct Fixture {
    pinned: AccountKeys,
    conflicting: Vec<u8>,
    conflicting_pq: Vec<u8>,
    post_quantum_signature: Range<usize>,
}

fn pq_key_of(seed: &[u8; 64]) -> IdentityPqKey {
    Seed::from_provisioning(seed)
        .expect("canonical")
        .identity_pq()
        .expect("pq")
}

fn fixture() -> &'static Fixture {
    static FIXTURE: OnceLock<Fixture> = OnceLock::new();
    FIXTURE.get_or_init(|| {
        let seed = Seed::from_provisioning(SEED_V1).expect("canonical");
        let identity = seed.identity().expect("identity");
        let identity_pq = seed.identity_pq().expect("pq");
        let pinned = RecordSigner::new(&identity, &identity_pq)
            .expect("the pair of one seed")
            .keys()
            .clone();
        let foreign_pq = pq_key_of(SEED_V2);
        let conflicting = RecordSigner::conflicting_identity_doc_for_tests(
            &identity,
            &pinned,
            &foreign_pq,
            2,
            Vec::new(),
        )
        .expect("signed");
        let signature = Signed::<IdentityDoc>::decode(&conflicting)
            .expect("decodes")
            .signature;
        let post_quantum = signature.post_quantum().as_slice();
        let start = conflicting
            .windows(post_quantum.len())
            .position(|window| window == post_quantum)
            .expect("the ML-DSA-87 signature is in the record");
        Fixture {
            pinned,
            conflicting,
            conflicting_pq: foreign_pq
                .public_key()
                .expect("pq public")
                .as_bytes()
                .to_vec(),
            post_quantum_signature: start..start + post_quantum.len(),
        }
    })
}

/// [`IdentityConflict::prove`] and the work it did, counted from right before
/// the call.
fn prove_counted(
    bytes: &[u8],
    pinned: &AccountKeys,
) -> (Result<IdentityConflict, IdentityConflictError>, WorkCounts) {
    work_count::reset();
    let result = IdentityConflict::prove(bytes, pinned);
    (result, work_count::take())
}

/// `bytes` decoded, changed by `change`, and encoded again.
fn re_encoded(bytes: &[u8], change: impl FnOnce(&mut Signed<IdentityDoc>)) -> Vec<u8> {
    let mut signed = Signed::<IdentityDoc>::decode(bytes).expect("decodes");
    change(&mut signed);
    signed.encode().expect("encodes")
}

#[test]
fn a_proof_costs_one_classical_check_and_no_post_quantum_check() {
    let fixture = fixture();
    let (result, counts) = prove_counted(&fixture.conflicting, &fixture.pinned);
    let proof = result.expect("a conflict");
    assert_eq!(
        proof.conflicting_pq_key_bytes().as_slice(),
        fixture.conflicting_pq
    );
    assert_eq!(counts.classical_signature_checks, 1);
    assert_eq!(counts.post_quantum_signature_checks, 0);
}

/// Every refusal: no ML-DSA-87 check ever, and an `XEdDSA` check only for the
/// refusal of the signature itself.
#[test]
fn no_refusal_runs_a_post_quantum_check_and_only_a_bad_signature_costs_a_classical_one() {
    let fixture = fixture();
    let seed = Seed::from_provisioning(SEED_V1).expect("canonical");
    let identity = seed.identity().expect("identity");
    let identity_pq = seed.identity_pq().expect("pq");
    let same_pq = RecordSigner::new(&identity, &identity_pq)
        .expect("signer")
        .identity_doc(3, Vec::new(), None)
        .expect("signed");
    let other = Seed::from_provisioning(SEED_V2).expect("canonical");
    let other_identity = other.identity().expect("identity");
    let other_pq = other.identity_pq().expect("pq");
    let other_account = RecordSigner::new(&other_identity, &other_pq)
        .expect("signer")
        .identity_doc(2, Vec::new(), None)
        .expect("signed");
    let forged = re_encoded(&fixture.conflicting, |signed| {
        let mut classical = *signed.signature.classical();
        classical[0] ^= 0x01;
        let post_quantum = Box::new(*signed.signature.post_quantum());
        signed.signature = RecordSignature::new(classical, post_quantum);
    });
    let oversize = vec![0_u8; MAX_RECORD_BYTES + 1];
    let cases: [(&str, &[u8], IdentityConflictError, u32); 4] = [
        (
            "same PQ key",
            same_pq.as_slice(),
            IdentityConflictError::SamePqKey,
            0,
        ),
        (
            "another account",
            other_account.as_slice(),
            IdentityConflictError::WrongAccount,
            0,
        ),
        (
            "forged classical signature",
            forged.as_slice(),
            IdentityConflictError::InvalidSignature,
            1,
        ),
        (
            "over the size cap",
            oversize.as_slice(),
            IdentityConflictError::Encoding(
                pigeon_proto::identity_records::RecordEncodingError::TooLarge {
                    len: MAX_RECORD_BYTES + 1,
                    max: MAX_RECORD_BYTES,
                },
            ),
            0,
        ),
    ];
    for (name, bytes, error, classical) in cases {
        let (result, counts) = prove_counted(bytes, &fixture.pinned);
        assert_eq!(result.err(), Some(error), "{name}");
        assert_eq!(counts.post_quantum_signature_checks, 0, "{name}");
        assert_eq!(counts.classical_signature_checks, classical, "{name}");
    }
}

/// The twin of unit test 6: the type byte `0x06` is refused before the key
/// reaches libsignal and before anything is hashed.
#[test]
fn a_non_canonical_identity_key_is_refused_before_any_hash_or_key_check() {
    let fixture = fixture();
    let bytes = re_encoded(&fixture.conflicting, |signed| {
        signed.fields.identity_public_key[0] = 0x06;
    });
    let (result, counts) = prove_counted(&bytes, &fixture.pinned);
    assert_eq!(result.err(), Some(IdentityConflictError::InvalidKey));
    assert_eq!(counts, NO_WORK);
}

proptest! {
    // No regression file is written into the tree (testing.md, "Tests first").
    #![proptest_config(ProptestConfig {
        cases: 256,
        failure_persistence: None,
        ..ProptestConfig::default()
    })]

    /// One byte of the conflicting record changed anywhere: no panic, no
    /// ML-DSA-87 check, and a proof only when the byte lies in the ML-DSA-87
    /// signature, the one field the classical signature does not cover and the
    /// proof never reads.
    #[test]
    fn mutating_any_byte_of_a_conflicting_record_never_panics_and_proves_only_an_intact_classical_signature(
        position in any::<prop::sample::Index>(),
        mask in 1..=u8::MAX,
    ) {
        let fixture = fixture();
        let mut bytes = fixture.conflicting.clone();
        let at = position.index(bytes.len());
        bytes[at] ^= mask;
        let (result, counts) = prove_counted(&bytes, &fixture.pinned);
        prop_assert_eq!(counts.post_quantum_signature_checks, 0);
        prop_assert_eq!(result.is_ok(), fixture.post_quantum_signature.contains(&at));
        if let Ok(proof) = result {
            prop_assert_eq!(
                proof.conflicting_pq_key_bytes().as_slice(),
                fixture.conflicting_pq.as_slice()
            );
        }
    }
}
