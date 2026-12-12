// SPDX-License-Identifier: AGPL-3.0-only
//! [`IdentityConflict::prove`] with real seeds and real signatures (ADR 0012
//! section 2.8, "Proof of an identity conflict"; ADR 0011 section 2.6, "Proof
//! of an identity conflict"). Each test asserts the exact result and the
//! signature checks it cost (`verification_count`, taken right before the call
//! under test).

use pigeon_proto::identity_records::{
    IdentityDoc, IdentityRecordFields, MAX_RECORD_BYTES, RecordEncodingError, RecordSignature,
    Signed,
};

use super::IdentityConflict;
use super::error::IdentityConflictError;
use crate::account::{AccountId, IdentityPqKeyHash};
use crate::dual_signature::verification_count::{self, Counts, NONE};
use crate::dual_signature::{dual_sign, dual_sign_unpaired};
use crate::error::RecordError;
use crate::identity::IdentityPrivateKey;
use crate::identity_pq::{IdentityPqKey, PQ_SIGNATURE_LEN};
use crate::identity_records::device_list::DeviceSet;
use crate::identity_records::identity_doc::{VerifiedIdentityDoc, identity_doc_fields};
use crate::identity_records::{AccountKeys, RecordSigner, account_keys_of, sign_fields};

/// Two canonical test seeds: Alice and Mallory, not accounts anybody uses.
const ALICE_SEED: &[u8; 64] = b"0123456789abcdefghijklmnopqrstuvwxyz0123456789abcdefghijklmnopqr";
const MALLORY_SEED: &[u8; 64] = b"zyxwvutsrqponmlkjihgfedcba9876543210zyxwvutsrqponmlkjihgfedcba98";

/// One `XEdDSA` check and no ML-DSA-87 check: the whole cost of a proof.
const ONE_CLASSICAL: Counts = Counts {
    classical: 1,
    post_quantum: 0,
};

/// The identity key and the PQ key of `seed`, both derived from it.
fn keys_of(seed: &[u8; 64]) -> (IdentityPrivateKey, IdentityPqKey) {
    let seed = crate::seed::Seed::from_provisioning(seed).expect("canonical");
    (
        seed.identity().expect("identity"),
        seed.identity_pq().expect("pq"),
    )
}

/// The keys a contact pinned for the account of `seed`.
fn pinned_keys_of(seed: &[u8; 64]) -> AccountKeys {
    let (identity, identity_pq) = keys_of(seed);
    RecordSigner::new(&identity, &identity_pq)
        .expect("the pair of one seed")
        .keys()
        .clone()
}

/// An `IdentityDoc` of Alice's account at `version`, signed by her identity
/// key, carrying Mallory's PQ key (and ML-DSA-87-signed by it): the conflict
/// record of the conflicting signer's mode (a).
fn conflicting_doc(version: u64) -> Vec<u8> {
    let (alice, _) = keys_of(ALICE_SEED);
    let (_, mallory_pq) = keys_of(MALLORY_SEED);
    RecordSigner::conflicting_identity_doc_for_tests(
        &alice,
        &pinned_keys_of(ALICE_SEED),
        &mallory_pq,
        version,
        Vec::new(),
    )
    .expect("signed")
}

/// `bytes` decoded, changed by `change`, and encoded again (the encoding stays
/// canonical; the signatures are not made again).
fn re_encoded(bytes: &[u8], change: impl FnOnce(&mut Signed<IdentityDoc>)) -> Vec<u8> {
    let mut signed = Signed::<IdentityDoc>::decode(bytes).expect("decodes");
    change(&mut signed);
    signed.encode().expect("encodes")
}

/// `bytes` with `classical` in place of the classical signature.
fn with_classical(bytes: &[u8], classical: [u8; 64]) -> Vec<u8> {
    re_encoded(bytes, |signed| {
        let post_quantum = Box::new(*signed.signature.post_quantum());
        signed.signature = RecordSignature::new(classical, post_quantum);
    })
}

/// [`IdentityConflict::prove`] and the signature checks it ran, counted from
/// right before the call.
fn prove_counted(
    bytes: &[u8],
    pinned: &AccountKeys,
) -> (Result<IdentityConflict, IdentityConflictError>, Counts) {
    verification_count::take();
    let result = IdentityConflict::prove(bytes, pinned);
    (result, verification_count::take())
}

/// The error of a refused proof (`IdentityConflict` has no `PartialEq`).
fn refusal(result: Result<IdentityConflict, IdentityConflictError>) -> IdentityConflictError {
    result.expect_err("a refusal, not a proof")
}

/// Test 1: the conflict a seed holder can sign is proved with one `XEdDSA`
/// check, and the proof names the record's account, version and PQ key.
#[test]
fn a_record_signed_by_the_pinned_identity_key_with_another_pq_key_proves_a_conflict() {
    let pinned = pinned_keys_of(ALICE_SEED);
    let (_, mallory_pq) = keys_of(MALLORY_SEED);
    let mallory_pq_public = mallory_pq.public_key().expect("pq public");
    let bytes = conflicting_doc(2);
    let (result, counts) = prove_counted(&bytes, &pinned);
    let proof = result.expect("a conflict");
    assert_eq!(counts, ONE_CLASSICAL);
    assert_eq!(proof.account_id(), pinned.account_id());
    assert_eq!(proof.version(), 2);
    assert_eq!(
        proof.conflicting_pq_key_bytes(),
        mallory_pq_public.as_bytes()
    );
    assert_ne!(
        proof.conflicting_pq_key_bytes(),
        pinned.identity_pq_public_key().as_bytes()
    );
}

/// Test 2: a classical signature with one bit changed in `R` or in `s` (the
/// low bit of `s`, so the scalar stays canonical and is checked) proves
/// nothing.
#[test]
fn a_forged_classical_signature_gives_no_proof() {
    let pinned = pinned_keys_of(ALICE_SEED);
    let bytes = conflicting_doc(2);
    let classical = *Signed::<IdentityDoc>::decode(&bytes)
        .expect("decodes")
        .signature
        .classical();
    for flipped_byte in [0, 32] {
        let mut forged = classical;
        forged[flipped_byte] ^= 0x01;
        let (result, counts) = prove_counted(&with_classical(&bytes, forged), &pinned);
        assert_eq!(
            refusal(result),
            IdentityConflictError::InvalidSignature,
            "byte {flipped_byte}"
        );
        assert_eq!(counts, ONE_CLASSICAL, "byte {flipped_byte}");
    }
}

/// Test 3: `s + L`, which libsignal alone accepts, is refused before the
/// `XEdDSA` check (ADR 0011 section 2.6, one encoding of the classical
/// signature).
#[test]
fn a_classical_signature_with_scalar_plus_l_gives_no_proof() {
    let pinned = pinned_keys_of(ALICE_SEED);
    let bytes = conflicting_doc(2);
    let signed = Signed::<IdentityDoc>::decode(&bytes).expect("decodes");
    let message = signed.fields.signed_message().expect("valid");
    let malleated = pigeon_keys::test_support::with_group_order_added(signed.signature.classical())
        .expect("s < L");
    assert!(
        pigeon_keys::test_support::libsignal_accepts(
            &pinned.identity_public_key().serialize(),
            &message,
            &malleated
        ),
        "control: libsignal alone accepts s + L"
    );
    let (result, counts) = prove_counted(&with_classical(&bytes, malleated), &pinned);
    assert_eq!(refusal(result), IdentityConflictError::InvalidSignature);
    assert_eq!(counts, NONE);
}

/// Test 4: Mallory's own honest `IdentityDoc` is no record of Alice's account.
#[test]
fn a_record_of_another_account_gives_no_proof() {
    let pinned = pinned_keys_of(ALICE_SEED);
    let (mallory, mallory_pq) = keys_of(MALLORY_SEED);
    let bytes = RecordSigner::new(&mallory, &mallory_pq)
        .expect("signer")
        .identity_doc(2, Vec::new(), None)
        .expect("signed");
    let (result, counts) = prove_counted(&bytes, &pinned);
    assert_eq!(refusal(result), IdentityConflictError::WrongAccount);
    assert_eq!(counts, NONE);
}

/// Test 5 (C1): a record that names Alice's account but carries Mallory's
/// identity key (and is signed by it) is refused at the byte compare of that
/// key (step 4), with the exact variant and no signature check. Without step 4
/// the record would fail only at step 9, after one `XEdDSA` check.
#[test]
fn a_record_with_another_identity_key_is_refused_before_any_signature() {
    let pinned = pinned_keys_of(ALICE_SEED);
    let (mallory, mallory_pq) = keys_of(MALLORY_SEED);
    let mallory_keys =
        account_keys_of(mallory.public_key().expect("public"), &mallory_pq).expect("keys");
    let mut fields = identity_doc_fields(&mallory_keys, 2, Vec::new());
    fields.account_id = *pinned.account_id().as_bytes();
    let bytes = sign_fields(fields, |domain, signed_fields| {
        dual_sign(&mallory, &mallory_pq, domain, signed_fields)
    })
    .expect("signed");
    let (result, counts) = prove_counted(&bytes, &pinned);
    assert_eq!(refusal(result), IdentityConflictError::OtherIdentityKey);
    assert_eq!(counts, NONE);
}

/// C2: under `AccountId` v2 a conflict record is inconsistent by construction:
/// its `account_id` field is the pinned account, and its keys (Alice's classical
/// key with Mallory's PQ key) hash to another account. `prove` never computes
/// that hash again, so the record still proves the conflict.
#[test]
fn a_v2_conflict_record_whose_keys_do_not_hash_to_its_account_proves_the_conflict() {
    let pinned = pinned_keys_of(ALICE_SEED);
    let (_, mallory_pq) = keys_of(MALLORY_SEED);
    let bytes = conflicting_doc(2);
    let fields = Signed::<IdentityDoc>::decode(&bytes)
        .expect("decodes")
        .fields;
    assert_eq!(&fields.account_id, pinned.account_id().as_bytes());
    let of_its_keys = AccountId::of(
        pinned.identity_public_key(),
        &IdentityPqKeyHash::of(&mallory_pq.public_key().expect("pq public")),
    );
    assert_ne!(
        &of_its_keys,
        pinned.account_id(),
        "its keys name another account"
    );
    let (result, counts) = prove_counted(&bytes, &pinned);
    let proof = result.expect("a conflict");
    assert_eq!(proof.account_id(), pinned.account_id());
    assert_eq!(counts, ONE_CLASSICAL);
}

/// Test 17 (addendum A3): a record signed by Alice's identity key with
/// Mallory's PQ key, whose `account_id` field names another account, is
/// refused at that field (step 2), although its key is Alice's pinned key and
/// its classical signature is valid.
#[test]
fn a_record_signed_by_the_pinned_identity_key_for_another_account_id_gives_no_proof() {
    let pinned = pinned_keys_of(ALICE_SEED);
    let (alice, _) = keys_of(ALICE_SEED);
    let (mallory, mallory_pq) = keys_of(MALLORY_SEED);
    let alice_public = alice.public_key().expect("public");
    let other_account = *RecordSigner::new(&mallory, &mallory_pq)
        .expect("signer")
        .keys()
        .account_id();
    let keys = account_keys_of(alice_public, &mallory_pq).expect("keys");
    let mut fields = identity_doc_fields(&keys, 2, Vec::new());
    fields.account_id = *other_account.as_bytes();
    let bytes = sign_fields(fields, |domain, signed_fields| {
        dual_sign_unpaired(&alice, &mallory_pq, domain, signed_fields)
    })
    .expect("signed");
    let (result, counts) = prove_counted(&bytes, &pinned);
    assert_eq!(refusal(result), IdentityConflictError::WrongAccount);
    assert_eq!(counts, NONE);
}

/// Test 6: an identity key with the type byte `0x06` is refused before it is
/// hashed (the `work_count` twin in `tests/it/identity_conflict.rs` counts the
/// hashed bytes).
#[test]
fn a_record_with_a_non_canonical_identity_key_gives_no_proof_before_any_hash() {
    let pinned = pinned_keys_of(ALICE_SEED);
    let bytes = re_encoded(&conflicting_doc(2), |signed| {
        signed.fields.identity_public_key[0] = 0x06;
    });
    let (result, counts) = prove_counted(&bytes, &pinned);
    assert_eq!(refusal(result), IdentityConflictError::InvalidKey);
    assert_eq!(counts, NONE);
}

/// Test 7: Alice's own newer `IdentityDoc` carries the pinned PQ key: no
/// conflict, and no signature work (the caller verifies it as a record).
#[test]
fn a_record_carrying_the_pinned_pq_key_is_not_a_conflict() {
    let pinned = pinned_keys_of(ALICE_SEED);
    let (alice, alice_pq) = keys_of(ALICE_SEED);
    let bytes = RecordSigner::new(&alice, &alice_pq)
        .expect("signer")
        .identity_doc(3, Vec::new(), None)
        .expect("signed");
    let (result, counts) = prove_counted(&bytes, &pinned);
    assert_eq!(refusal(result), IdentityConflictError::SamePqKey);
    assert_eq!(counts, NONE);
}

/// Test 8: a padded varint, a trailing byte and one byte over the size cap are
/// refused by the decoder, before any key is read.
#[test]
fn a_non_canonical_or_oversize_record_gives_no_proof() {
    let pinned = pinned_keys_of(ALICE_SEED);
    let bytes = conflicting_doc(2);
    // Field 2 (version) follows the 34 bytes of field 1: tag 0x10, value 2.
    let version_at = 2 + 32;
    assert_eq!(&bytes[version_at..version_at + 2], &[0x10, 0x02]);
    let mut padded = bytes.clone();
    padded.splice(version_at..version_at + 2, [0x10, 0x82, 0x00]);
    let (result, counts) = prove_counted(&padded, &pinned);
    assert_eq!(
        refusal(result),
        IdentityConflictError::Encoding(RecordEncodingError::NotCanonical)
    );
    assert_eq!(counts, NONE);

    let mut trailing = bytes;
    trailing.push(0x00);
    let (result, counts) = prove_counted(&trailing, &pinned);
    assert!(matches!(
        refusal(result),
        IdentityConflictError::Encoding(_)
    ));
    assert_eq!(counts, NONE);

    let oversize = vec![0_u8; MAX_RECORD_BYTES + 1];
    let (result, counts) = prove_counted(&oversize, &pinned);
    assert_eq!(
        refusal(result),
        IdentityConflictError::Encoding(RecordEncodingError::TooLarge {
            len: MAX_RECORD_BYTES + 1,
            max: MAX_RECORD_BYTES,
        })
    );
    assert_eq!(counts, NONE);
}

/// Test 9: the ML-DSA-87 signature is required at its exact length and never
/// checked: all zero, it still proves the conflict, with no ML-DSA-87 check.
#[test]
fn the_ml_dsa_signature_of_a_conflicting_record_is_never_checked() {
    let pinned = pinned_keys_of(ALICE_SEED);
    let bytes = re_encoded(&conflicting_doc(2), |signed| {
        let classical = *signed.signature.classical();
        signed.signature = RecordSignature::new(classical, Box::new([0; PQ_SIGNATURE_LEN]));
    });
    let (result, counts) = prove_counted(&bytes, &pinned);
    let proof = result.expect("a conflict");
    assert_eq!(proof.version(), 2);
    assert_eq!(counts, ONE_CLASSICAL);
}

/// Test 10: domain separation. A `DeviceList` signed by Alice's identity key is
/// no `IdentityDoc`, and its classical signature moved into a conflicting
/// `IdentityDoc` does not verify there.
#[test]
fn a_device_list_signed_by_the_pinned_identity_key_is_no_identity_conflict() {
    let pinned = pinned_keys_of(ALICE_SEED);
    let (alice, alice_pq) = keys_of(ALICE_SEED);
    let mut devices = DeviceSet::new();
    let device_key = crate::device_auth::DeviceAuthKey::generate_for_tests().expect("random");
    devices
        .add(
            crate::device::DeviceId::new(1).expect("id"),
            device_key.public_key().expect("public"),
        )
        .expect("added");
    let list = RecordSigner::new(&alice, &alice_pq)
        .expect("signer")
        .device_list(2, &devices, &[])
        .expect("signed");
    let (result, counts) = prove_counted(&list, &pinned);
    assert!(matches!(
        refusal(result),
        IdentityConflictError::Encoding(_)
    ));
    assert_eq!(counts, NONE);

    let list_classical = *Signed::<pigeon_proto::identity_records::DeviceList>::decode(&list)
        .expect("decodes")
        .signature
        .classical();
    let moved = with_classical(&conflicting_doc(2), list_classical);
    let (result, counts) = prove_counted(&moved, &pinned);
    assert_eq!(refusal(result), IdentityConflictError::InvalidSignature);
    assert_eq!(counts, ONE_CLASSICAL);
}

/// Test 11: no version rule. A conflicting record older than the `IdentityDoc`
/// the contact holds still proves the conflict.
#[test]
fn an_older_conflicting_record_still_proves_the_conflict() {
    let (alice, alice_pq) = keys_of(ALICE_SEED);
    let held = RecordSigner::new(&alice, &alice_pq)
        .expect("signer")
        .identity_doc(5, Vec::new(), None)
        .expect("signed");
    let account = *pinned_keys_of(ALICE_SEED).account_id();
    let held = VerifiedIdentityDoc::verify(&held, &account, None, None).expect("held doc");
    let (result, counts) = prove_counted(&conflicting_doc(1), held.keys());
    let proof = result.expect("a conflict at a lower version");
    assert_eq!(proof.version(), 1);
    assert!(proof.version() < held.version());
    assert_eq!(counts, ONE_CLASSICAL);
}

/// Test 12: proving the conflict changes nothing for the verifier: the record
/// stays refused at the `AccountId` step (`WrongAccount`, with or without the
/// pin: its keys name another account) before any signature work.
#[test]
fn the_conflicting_record_stays_refused_by_verify_before_any_signature() {
    let pinned = pinned_keys_of(ALICE_SEED);
    let bytes = conflicting_doc(2);
    let _proof = IdentityConflict::prove(&bytes, &pinned).expect("a conflict");
    verification_count::take();
    for pin in [Some(pinned.identity_pq_public_key()), None] {
        assert_eq!(
            VerifiedIdentityDoc::verify(&bytes, pinned.account_id(), pin, None),
            Err(RecordError::WrongAccount)
        );
    }
    assert_eq!(verification_count::take(), NONE);
}

/// The printout names the account and the version, never the 2 592 key bytes.
#[test]
fn debug_shows_the_account_and_the_version_only() {
    let pinned = pinned_keys_of(ALICE_SEED);
    let proof = IdentityConflict::prove(&conflicting_doc(2), &pinned).expect("a conflict");
    assert_eq!(
        format!("{proof:?}"),
        format!(
            "IdentityConflict {{ account_id: {:?}, version: 2, .. }}",
            pinned.account_id()
        )
    );
}
