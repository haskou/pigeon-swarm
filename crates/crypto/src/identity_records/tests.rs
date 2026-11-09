// SPDX-License-Identifier: AGPL-3.0-only
//! The private steps of `identity_records`; the records themselves are tested
//! through the public API with real keys in `tests/identity_records*.rs`.

use super::*;

#[test]
fn a_newer_version_passes_and_an_equal_or_lower_one_is_refused() {
    assert_eq!(check_newer(1, None), Ok(()));
    assert_eq!(check_newer(0, None), Ok(()));
    assert_eq!(check_newer(5, Some(4)), Ok(()));
    assert_eq!(
        check_newer(4, Some(4)),
        Err(RecordError::NotNewer {
            received: 4,
            known: 4
        })
    );
    assert_eq!(
        check_newer(3, Some(4)),
        Err(RecordError::NotNewer {
            received: 3,
            known: 4
        })
    );
    assert_eq!(
        check_newer(u64::MAX, Some(u64::MAX)),
        Err(RecordError::NotNewer {
            received: u64::MAX,
            known: u64::MAX
        })
    );
}

#[test]
fn the_version_after_the_last_one_does_not_exist() {
    assert_eq!(next_version(0), Ok(1));
    assert_eq!(next_version(u64::MAX - 1), Ok(u64::MAX));
    assert_eq!(next_version(u64::MAX), Err(RecordError::VersionExhausted));
}

#[test]
fn a_pinned_key_change_keeps_its_own_error_and_every_other_failure_is_a_bad_signature() {
    let seed = crate::seed::Seed::from_provisioning(
        b"0123456789abcdefghijklmnopqrstuvwxyz0123456789abcdefghijklmnopqr",
    )
    .expect("canonical");
    let other = crate::seed::Seed::from_provisioning(
        b"zyxwvutsrqponmlkjihgfedcba9876543210zyxwvutsrqponmlkjihgfedcba98",
    )
    .expect("canonical");
    let (identity, identity_pq) = (
        seed.identity().expect("key"),
        seed.identity_pq().expect("pq"),
    );
    let signer = RecordSigner::new(&identity, &identity_pq).expect("signer");
    let other_pq = other
        .identity_pq()
        .expect("pq")
        .public_key()
        .expect("public");
    let bytes = signer
        .profile(1, profile::ProfileContent::default())
        .expect("signed");
    let record = <wire_records::Profile as RecordCodec>::decode(&bytes).expect("decodes");
    assert_eq!(verify_decoded(&record, signer.keys(), None, None), Ok(()));
    assert_eq!(
        verify_decoded(&record, signer.keys(), Some(&other_pq), None),
        Err(RecordError::PinnedKeyChanged)
    );
    let mut wrong_keys = signer.keys().clone();
    wrong_keys.identity_pq = other_pq;
    assert_eq!(
        verify_decoded(&record, &wrong_keys, None, None),
        Err(RecordError::InvalidSignature)
    );
}

/// Two canonical test seeds: Alice and Mallory, not accounts anybody uses.
const ALICE_SEED: &[u8; 64] = b"0123456789abcdefghijklmnopqrstuvwxyz0123456789abcdefghijklmnopqr";
const MALLORY_SEED: &[u8; 64] = b"zyxwvutsrqponmlkjihgfedcba9876543210zyxwvutsrqponmlkjihgfedcba98";

/// The identity key and the PQ key of `seed`, both derived from it.
fn keys_of(seed: &[u8; 64]) -> (IdentityPrivateKey, IdentityPqKey) {
    let seed = crate::seed::Seed::from_provisioning(seed).expect("canonical");
    (
        seed.identity().expect("identity"),
        seed.identity_pq().expect("pq"),
    )
}

/// ADR 0012 section 2.8 (SL-HOLD-PS971 F1): a signer takes only the two keys
/// of one seed. A PQ key of another seed is refused in both directions, and
/// the pair of one seed still makes a signer whose keys are that seed's.
#[test]
fn a_record_signer_refuses_a_pq_key_of_another_seed() {
    let (alice, alice_pq) = keys_of(ALICE_SEED);
    let (mallory, mallory_pq) = keys_of(MALLORY_SEED);
    assert_eq!(
        RecordSigner::new(&alice, &mallory_pq).err(),
        Some(RecordError::UnpairedIdentityKeys)
    );
    assert_eq!(
        RecordSigner::new(&mallory, &alice_pq).err(),
        Some(RecordError::UnpairedIdentityKeys)
    );
    let signer = RecordSigner::new(&alice, &alice_pq).expect("the pair of one seed");
    assert_eq!(
        signer.keys().identity_public_key(),
        &alice.public_key().expect("public")
    );
    assert_eq!(
        signer.keys().identity_pq_public_key(),
        &alice_pq.public_key().expect("pq public")
    );
}

/// The test-only signer makes the record a seed holder could make with a PQ
/// key the account never had: it verifies under its own two keys when the
/// verifier pinned nothing, and the pin of the seed's PQ key refuses it before
/// any signature work.
#[test]
fn the_conflicting_signer_carries_a_pq_key_not_derived_from_the_seed() {
    let (alice, alice_pq) = keys_of(ALICE_SEED);
    let (_, mallory_pq) = keys_of(MALLORY_SEED);
    let alice_public = alice.public_key().expect("public");
    let account = AccountId::of(&alice_public);
    let seed_pq = alice_pq.public_key().expect("pq public");
    let bytes =
        RecordSigner::conflicting_identity_doc_for_tests(&alice, &mallory_pq, 2, Vec::new())
            .expect("signed");
    let doc = identity_doc::VerifiedIdentityDoc::verify(&bytes, &account, None, None)
        .expect("both signatures verify under the record's own keys");
    assert_eq!(doc.keys().identity_public_key(), &alice_public);
    assert_eq!(
        doc.keys().identity_pq_public_key(),
        &mallory_pq.public_key().expect("pq public")
    );
    assert_ne!(doc.keys().identity_pq_public_key(), &seed_pq);
    crate::dual_signature::verification_count::take();
    assert_eq!(
        identity_doc::VerifiedIdentityDoc::verify(&bytes, &account, Some(&seed_pq), None),
        Err(RecordError::PinnedKeyChanged)
    );
    assert_eq!(
        crate::dual_signature::verification_count::take(),
        crate::dual_signature::verification_count::NONE
    );
}

/// The `DeviceList` twin (SL-HOLD-PS1060 H2): the list verifies under the keys
/// of the conflicting `IdentityDoc` with no pin, the pin of the seed's PQ key
/// refuses it, and the seed's own keys do not verify it.
#[test]
fn the_conflicting_device_list_signer_carries_a_pq_key_not_derived_from_the_seed() {
    let (alice, alice_pq) = keys_of(ALICE_SEED);
    let (_, mallory_pq) = keys_of(MALLORY_SEED);
    let account = AccountId::of(&alice.public_key().expect("public"));
    let seed_pq = alice_pq.public_key().expect("pq public");
    let doc_bytes =
        RecordSigner::conflicting_identity_doc_for_tests(&alice, &mallory_pq, 2, Vec::new())
            .expect("signed");
    let doc = identity_doc::VerifiedIdentityDoc::verify(&doc_bytes, &account, None, None)
        .expect("conflicting doc");
    let mut devices = device_list::DeviceSet::new();
    let device_key = crate::device_auth::DeviceAuthKey::generate_for_tests().expect("random");
    devices
        .add(
            crate::device::DeviceId::new(1).expect("id"),
            device_key.public_key().expect("public"),
        )
        .expect("added");
    let bytes = RecordSigner::conflicting_device_list_for_tests(&alice, &mallory_pq, 3, &devices)
        .expect("signed");
    let list = device_list::VerifiedDeviceList::verify(&bytes, doc.keys(), None)
        .expect("both signatures verify under the conflicting doc's keys");
    assert_eq!(list.version(), 3);
    let record = <wire_records::DeviceList as RecordCodec>::decode(&bytes).expect("decodes");
    assert_eq!(verify_decoded(&record, doc.keys(), None, None), Ok(()));
    assert_eq!(
        verify_decoded(&record, doc.keys(), Some(&seed_pq), None),
        Err(RecordError::PinnedKeyChanged)
    );
    let seed_signer = RecordSigner::new(&alice, &alice_pq).expect("the pair of one seed");
    assert_eq!(
        device_list::VerifiedDeviceList::verify(&bytes, seed_signer.keys(), None),
        Err(RecordError::InvalidSignature)
    );
}
