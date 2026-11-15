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
    let seed = crate::mothers::seed_a().expect("canonical");
    let other = crate::mothers::seed_b().expect("canonical");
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

/// `AccountKeys::pq_key_hash` is the hash of the PQ key the value carries, the
/// one its `AccountId` was computed with (spec section 3.13.7), for the keys of
/// the own seed pair and for the keys of a verified doc.
#[test]
fn the_account_keys_carry_the_pq_key_hash_of_their_pq_key() {
    let (alice, alice_pq) = alice();
    let signer = RecordSigner::new(&alice, &alice_pq).expect("signer");
    let bytes = signer.identity_doc(1, Vec::new()).expect("signed");
    let own = signer.keys();
    let doc = identity_doc::VerifiedIdentityDoc::verify(&bytes, own.account_id(), None, None)
        .expect("verifies");
    for keys in [own, doc.keys()] {
        let expected = IdentityPqKeyHash::of(keys.identity_pq_public_key());
        assert_eq!(keys.pq_key_hash(), &expected);
        assert_eq!(
            &AccountId::of(keys.identity_public_key(), keys.pq_key_hash()),
            keys.account_id()
        );
    }
    let (_, mallory_pq) = mallory();
    assert_ne!(
        own.pq_key_hash(),
        &IdentityPqKeyHash::of(&mallory_pq.public_key().expect("pq public"))
    );
}

/// The identity key and the PQ key of the test mother `seed` (Alice is account
/// A, Mallory account B), both derived from it.
fn keys_of(
    seed: fn() -> Result<crate::seed::Seed, crate::error::SeedError>,
) -> (IdentityPrivateKey, IdentityPqKey) {
    let seed = seed().expect("canonical");
    (
        seed.identity().expect("identity"),
        seed.identity_pq().expect("pq"),
    )
}

fn alice() -> (IdentityPrivateKey, IdentityPqKey) {
    keys_of(crate::mothers::seed_a)
}

fn mallory() -> (IdentityPrivateKey, IdentityPqKey) {
    keys_of(crate::mothers::seed_b)
}

/// ADR 0012 section 2.8 (SL-HOLD-PS971 F1): a signer takes only the two keys
/// of one seed. A PQ key of another seed is refused in both directions, and
/// the pair of one seed still makes a signer whose keys are that seed's.
#[test]
fn a_record_signer_refuses_a_pq_key_of_another_seed() {
    let (alice, alice_pq) = alice();
    let (mallory, mallory_pq) = mallory();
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

/// Mode (b) of the test-only signer (`shared_classical_key_*`): the record a
/// seed holder could make with a PQ key the account never had, under the account
/// of the classical key and that PQ key. It verifies under its own two keys
/// when the verifier pinned nothing, it is not the seed's account, and the pin
/// of the seed's PQ key refuses it before any signature work.
#[test]
fn the_shared_classical_key_signer_carries_a_pq_key_not_derived_from_the_seed() {
    let (alice, alice_pq) = alice();
    let (_, mallory_pq) = mallory();
    let alice_public = alice.public_key().expect("public");
    let mallory_pq_public = mallory_pq.public_key().expect("pq public");
    let account = AccountId::of(&alice_public, &IdentityPqKeyHash::of(&mallory_pq_public));
    let own = crate::mothers::account_keys_a().expect("account a");
    assert_ne!(
        &account,
        own.account_id(),
        "another account, same classical key"
    );
    let seed_pq = alice_pq.public_key().expect("pq public");
    let bytes = RecordSigner::shared_classical_key_identity_doc_for_tests(
        &alice,
        &mallory_pq,
        2,
        Vec::new(),
    )
    .expect("signed");
    let doc = identity_doc::VerifiedIdentityDoc::verify(&bytes, &account, None, None)
        .expect("both signatures verify under the record's own keys");
    assert_eq!(doc.keys().identity_public_key(), &alice_public);
    assert_eq!(doc.keys().identity_pq_public_key(), &mallory_pq_public);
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

/// The `DeviceList` twin of mode (b) (SL-HOLD-PS1060 H2): the list verifies
/// under the keys of the shared-classical-key `IdentityDoc` with no pin, the pin
/// of the seed's PQ key refuses it, and the seed's own keys do not verify it.
#[test]
fn the_shared_classical_key_device_list_signer_carries_a_pq_key_not_derived_from_the_seed() {
    let (alice, alice_pq) = alice();
    let (_, mallory_pq) = mallory();
    let account = AccountId::of(
        &alice.public_key().expect("public"),
        &IdentityPqKeyHash::of(&mallory_pq.public_key().expect("pq public")),
    );
    let seed_pq = alice_pq.public_key().expect("pq public");
    let doc_bytes = RecordSigner::shared_classical_key_identity_doc_for_tests(
        &alice,
        &mallory_pq,
        2,
        Vec::new(),
    )
    .expect("signed");
    let doc = identity_doc::VerifiedIdentityDoc::verify(&doc_bytes, &account, None, None)
        .expect("shared-classical-key doc");
    let devices = one_device();
    let bytes =
        RecordSigner::shared_classical_key_device_list_for_tests(&alice, &mallory_pq, 3, &devices)
            .expect("signed");
    let list = device_list::VerifiedDeviceList::verify(&bytes, doc.keys(), None)
        .expect("both signatures verify under the doc's keys");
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
        Err(RecordError::WrongAccount)
    );
}

/// The first-sight attack under v2 (SL-HOLD-PS1177 T5): a doc under the victim's
/// real account with the victim's real classical key and a foreign PQ key,
/// both signatures valid, is refused at the `AccountId` step even when the
/// verifier pinned nothing. Mode (a) of the test-only signer.
#[test]
fn a_doc_with_the_real_classical_key_and_a_foreign_pq_key_is_refused_without_a_pin() {
    let (alice, _) = alice();
    let (_, mallory_pq) = mallory();
    let victim = crate::mothers::account_keys_a().expect("account a");
    let bytes = RecordSigner::conflicting_identity_doc_for_tests(
        &alice,
        &victim,
        &mallory_pq,
        2,
        Vec::new(),
    )
    .expect("signed");
    let record = <wire_records::IdentityDoc as RecordCodec>::decode(&bytes).expect("decodes");
    assert_eq!(&record.fields.account_id, victim.account_id().as_bytes());
    assert_eq!(
        record.fields.identity_public_key,
        victim.identity_public_key().serialize()
    );
    assert_eq!(
        identity_doc::VerifiedIdentityDoc::verify(&bytes, victim.account_id(), None, None),
        Err(RecordError::WrongAccount)
    );
    assert_eq!(
        identity_doc::VerifiedIdentityDoc::verify(
            &bytes,
            victim.account_id(),
            Some(victim.identity_pq_public_key()),
            None
        ),
        Err(RecordError::WrongAccount)
    );
}

/// SL-HOLD-PS1177 T7: the `AccountId` step comes before the signatures, so a doc
/// whose keys do not hash to its account costs no `XEdDSA` and no ML-DSA-87
/// verify.
#[test]
fn a_doc_whose_keys_do_not_hash_to_its_account_costs_no_signature_verify() {
    let (alice, _) = alice();
    let (_, mallory_pq) = mallory();
    let victim = crate::mothers::account_keys_a().expect("account a");
    let bytes = RecordSigner::conflicting_identity_doc_for_tests(
        &alice,
        &victim,
        &mallory_pq,
        2,
        Vec::new(),
    )
    .expect("signed");
    crate::dual_signature::verification_count::take();
    assert_eq!(
        identity_doc::VerifiedIdentityDoc::verify(&bytes, victim.account_id(), None, None),
        Err(RecordError::WrongAccount)
    );
    assert_eq!(
        crate::dual_signature::verification_count::take(),
        crate::dual_signature::verification_count::NONE
    );
}

/// Mode (a) takes the victim's classical key only: another identity key is
/// refused before any signature, so a test cannot build a conflict record that
/// names an account under a key it does not carry.
#[test]
fn the_conflict_signer_refuses_an_identity_key_that_is_not_the_victims() {
    let (alice, _) = alice();
    let (_, mallory_pq) = mallory();
    let other = crate::mothers::account_keys_c().expect("account c");
    assert_eq!(
        RecordSigner::conflicting_identity_doc_for_tests(
            &alice,
            &other,
            &mallory_pq,
            2,
            Vec::new()
        ),
        Err(RecordError::WrongAccount)
    );
    assert_eq!(
        RecordSigner::conflicting_device_list_for_tests(
            &alice,
            &other,
            &mallory_pq,
            3,
            &one_device()
        ),
        Err(RecordError::WrongAccount)
    );
}

/// The `DeviceList` of mode (a): under the victim's real account, so the keys
/// of the victim's own doc do not verify it (the PQ signature is the foreign
/// key's), and neither do the keys of the shared-classical-key account (the
/// list names another account).
#[test]
fn the_conflict_device_list_is_under_the_victims_account_and_verifies_under_no_keys() {
    let (alice, _) = alice();
    let (_, mallory_pq) = mallory();
    let victim = crate::mothers::account_keys_a().expect("account a");
    let bytes = RecordSigner::conflicting_device_list_for_tests(
        &alice,
        &victim,
        &mallory_pq,
        3,
        &one_device(),
    )
    .expect("signed");
    let record = <wire_records::DeviceList as RecordCodec>::decode(&bytes).expect("decodes");
    assert_eq!(&record.fields.account_id, victim.account_id().as_bytes());
    assert_eq!(
        device_list::VerifiedDeviceList::verify(&bytes, &victim, None),
        Err(RecordError::InvalidSignature)
    );
    let shared = AccountKeys::of(
        alice.public_key().expect("public"),
        mallory_pq.public_key().expect("pq public"),
    );
    assert_eq!(
        device_list::VerifiedDeviceList::verify(&bytes, &shared, None),
        Err(RecordError::WrongAccount)
    );
}

fn one_device() -> device_list::DeviceSet {
    let mut devices = device_list::DeviceSet::new();
    let device_key = crate::device_auth::DeviceAuthKey::generate_for_tests().expect("random");
    devices
        .add(
            crate::device::DeviceId::new(1).expect("id"),
            device_key.public_key().expect("public"),
        )
        .expect("added");
    devices
}
