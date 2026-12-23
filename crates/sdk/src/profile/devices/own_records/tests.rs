// SPDX-License-Identifier: AGPL-3.0-only
//! The records a real profile published about itself: a `SQLCipher`
//! file in a temporary directory, Argon2id at its production cost, accounts and
//! records really signed. A restart is the profile dropped and opened again
//! from its file.

use std::path::PathBuf;

use pigeon_core::{account::Account, registration::network_ids};
use pigeon_crypto::{
    account::AccountId,
    device_auth::DeviceAuthKey,
    error::RecordError,
    identity_records::{RecordSigner, device_list::DeviceSet},
    registration_id::RegistrationId,
};
use pigeon_store::{
    contacts::SignedRecord,
    error::{IdentityError, OwnRecordError, StoreError},
    own_records::{self, Observed, OwnRecords},
};

use super::PublishedRecords;

mod floor_holder;
mod holder;
mod listing;
mod offered;
use crate::{
    error::{RecordCause, SdkError, StoreCause},
    profile::Profile,
};

const ALICE_SEED: &[u8; 64] = pigeon_crypto::mothers::provisioning_a();
const BOB_SEED: &[u8; 64] = pigeon_crypto::mothers::provisioning_b();
const PASSWORD: &str = "own records test password";
const RECORD_NAME: &str = "own.records.v1";

/// A profile file of the account of `seed`, which can be opened again.
struct Disk {
    _directory: tempfile::TempDir,
    path: PathBuf,
    seed: &'static [u8; 64],
}

impl Disk {
    fn new(seed: &'static [u8; 64]) -> (Self, Profile) {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("profile.db");
        let disk = Self {
            _directory: directory,
            path,
            seed,
        };
        // The first open makes the profile: no other handle is open yet, so it
        // takes the single-open lock, under which the key file of a new
        // profile is written.
        let profile =
            { Profile::open_or_create(&disk.path, PASSWORD.as_bytes(), disk.seed).unwrap() };
        (disk, profile)
    }

    /// Opens the profile from its file: a start of the application.
    ///
    /// The handle that made the disk may still be open, so this one plays
    /// another process on the file and skips the single-open lock.
    fn open(&self) -> Profile {
        Profile::sharing_the_file(|| {
            Profile::open_or_create(&self.path, PASSWORD.as_bytes(), self.seed)
        })
        .unwrap()
    }

    /// Opens the profile as the recovery that made it does, whatever its
    /// unconfirmed mark says.
    fn open_unconfirmed(&self) -> Profile {
        let seed = crate::test_support::seed::from_provisioning(self.seed).unwrap();
        Profile::open_unconfirmed_with_seed(
            &self.path,
            PASSWORD.as_bytes(),
            &seed,
            &crate::profile::environment::ProfileEnvironment::for_open(),
        )
        .unwrap()
    }
}

/// An account and the device key of its first device.
struct Person {
    account: Account,
    device_key: DeviceAuthKey,
}

impl Person {
    fn new(seed: &[u8; 64]) -> Self {
        Self {
            account: Account::from_seed_bytes(seed, RegistrationId::generate()).unwrap(),
            device_key: DeviceAuthKey::generate_for_tests().unwrap(),
        }
    }

    fn account_id(&self) -> AccountId {
        self.account.account_id().unwrap()
    }

    /// A newly signed `IdentityDoc`. Signing is randomized: the same version
    /// signed twice gives two different records.
    fn identity_doc(&self, version: u64) -> Vec<u8> {
        let (identity, identity_pq) = (
            self.account.identity().unwrap(),
            self.account.identity_pq().unwrap(),
        );
        RecordSigner::new(&identity, &identity_pq)
            .unwrap()
            .identity_doc(version, network_ids(&[b"public".to_vec()]).unwrap(), None)
            .unwrap()
    }

    /// The conflict `IdentityDoc` (mode (a)) of this account: its identity
    /// key with the ML-DSA-87 key of `other`, signed by both (the test-only
    /// signer: a signer refuses keys of two seeds).
    fn identity_doc_with_pq_key_of(&self, other: &Self, version: u64) -> Vec<u8> {
        let (identity, identity_pq) = (
            self.account.identity().unwrap(),
            other.account.identity_pq().unwrap(),
        );
        RecordSigner::conflicting_identity_doc_for_tests(
            &identity,
            self.account.keys().unwrap(),
            &identity_pq,
            version,
            network_ids(&[b"public".to_vec()]).unwrap(),
        )
        .unwrap()
    }

    /// A newly signed `DeviceList` listing the first device.
    fn device_list(&self, version: u64) -> Vec<u8> {
        let (identity, identity_pq) = (
            self.account.identity().unwrap(),
            self.account.identity_pq().unwrap(),
        );
        crate::test_support::signing::device_list(
            &RecordSigner::new(&identity, &identity_pq).unwrap(),
            version,
            &self.first_device(),
        )
        .unwrap()
    }

    /// A `DeviceList` (mode (a)) listing the first device, signed with the
    /// identity key of this account and the ML-DSA-87 key of `other` (the
    /// test-only signer).
    fn device_list_with_pq_key_of(&self, other: &Self, version: u64) -> Vec<u8> {
        let (identity, identity_pq) = (
            self.account.identity().unwrap(),
            other.account.identity_pq().unwrap(),
        );
        RecordSigner::conflicting_device_list_for_tests(
            &identity,
            self.account.keys().unwrap(),
            &identity_pq,
            version,
            &self.first_device(),
        )
        .unwrap()
    }

    /// The set with the first device only.
    fn first_device(&self) -> DeviceSet {
        crate::test_support::seed::first_devices(
            self.account.device_id(),
            self.device_key.public_key().unwrap(),
        )
    }
}

fn alice() -> Person {
    Person::new(ALICE_SEED)
}

/// The records the profile holds, which must exist.
fn held(profile: &Profile, person: &Person) -> PublishedRecords {
    profile
        .published_records_crypto(&person.account_id())
        .unwrap()
        .expect("published records")
}

fn keep(profile: &Profile, person: &Person, doc: &[u8], list: &[u8]) -> Result<(), SdkError> {
    profile.keep_published_records(&person.account_id(), doc, list)
}

#[test]
fn a_profile_that_published_nothing_has_no_records() {
    let (_disk, profile) = Disk::new(ALICE_SEED);
    assert!(
        profile
            .published_records_crypto(&alice().account_id())
            .unwrap()
            .is_none()
    );
}

#[test]
fn the_published_bytes_come_back_exactly_and_verified_after_a_restart() {
    let (disk, profile) = Disk::new(ALICE_SEED);
    let alice = alice();
    let (doc, list) = (alice.identity_doc(1), alice.device_list(1));
    keep(&profile, &alice, &doc, &list).unwrap();
    drop(profile);

    let restarted = disk.open();

    let records = held(&restarted, &alice);
    assert_eq!(records.identity_doc_bytes(), doc);
    assert_eq!(records.device_list_bytes(), list);
    assert_eq!(records.identity_doc_crypto().version(), 1);
    assert_eq!(records.device_list_crypto().version(), 1);
    assert_eq!(
        *records.device_list_crypto().account_id(),
        alice.account_id()
    );
}

#[test]
fn the_same_bytes_kept_again_are_accepted() {
    let (_disk, profile) = Disk::new(ALICE_SEED);
    let alice = alice();
    let (doc, list) = (alice.identity_doc(1), alice.device_list(1));
    keep(&profile, &alice, &doc, &list).unwrap();

    keep(&profile, &alice, &doc, &list).unwrap();

    assert_eq!(held(&profile, &alice).identity_doc_bytes(), doc);
}

/// The planted control: records signed again at the published
/// version are other bytes, the profile refuses to replace the published ones
/// with them, and a receiver that holds the published ones reports them as a
/// fork. Without the refusal the profile could hand out the second signature.
#[test]
fn records_signed_again_at_the_published_version_are_a_fork_and_are_refused() {
    let (disk, profile) = Disk::new(ALICE_SEED);
    let alice = alice();
    let (doc, list) = (alice.identity_doc(1), alice.device_list(1));
    keep(&profile, &alice, &doc, &list).unwrap();

    let (resigned_doc, resigned_list) = (alice.identity_doc(1), alice.device_list(1));
    assert_ne!(resigned_doc, doc, "signatures are randomized");
    assert_ne!(resigned_list, list, "signatures are randomized");
    for (new_doc, new_list) in [
        (&resigned_doc, &resigned_list),
        (&resigned_doc, &list),
        (&doc, &resigned_list),
    ] {
        assert_eq!(
            keep(&profile, &alice, new_doc, new_list).err(),
            Some(SdkError::Store(StoreCause(StoreError::OwnRecord(
                OwnRecordError::OwnRecordsNotNewer
            ))))
        );
    }
    let restarted = disk.open();
    assert_eq!(held(&restarted, &alice).identity_doc_bytes(), doc);
    assert_eq!(held(&restarted, &alice).device_list_bytes(), list);

    // A receiver that accepted the published bytes reports the re-signed ones.
    let (_receiver_disk, receiver) = Disk::new(BOB_SEED);
    receiver
        .accept_contact_crypto(&alice.account_id(), &doc, &list)
        .unwrap();
    assert!(matches!(
        receiver.accept_contact_crypto(&alice.account_id(), &resigned_doc, &list),
        Err(SdkError::PeerEquivocation {
            kind: crate::identifiers::RecordKind::IdentityDoc
        })
    ));
    // Another list for the held version teaches nothing: a plain refusal, not
    // an equivocation (ADR 0011 section 2.6, merge list, point 6.1).
    assert!(matches!(
        receiver.accept_contact_crypto(&alice.account_id(), &doc, &resigned_list),
        Err(SdkError::PeerRecord(RecordCause(RecordError::NotNewer {
            received: 1,
            known: 1
        })))
    ));
    // The bytes the profile hands out are accepted without a complaint.
    let handed_out = held(&restarted, &alice);
    receiver
        .accept_contact_crypto(
            &alice.account_id(),
            handed_out.identity_doc_bytes(),
            handed_out.device_list_bytes(),
        )
        .unwrap();
}

#[test]
fn a_higher_version_replaces_the_published_records() {
    let (disk, profile) = Disk::new(ALICE_SEED);
    let alice = alice();
    keep(
        &profile,
        &alice,
        &alice.identity_doc(1),
        &alice.device_list(1),
    )
    .unwrap();
    // The identity document stays at version 1, as published: only the list
    // moves.
    let first_doc = held(&profile, &alice).identity_doc_bytes().to_vec();
    let list = alice.device_list(2);
    keep(&profile, &alice, &first_doc, &list).unwrap();

    let restarted = disk.open();

    let records = held(&restarted, &alice);
    assert_eq!(records.identity_doc_bytes(), first_doc);
    assert_eq!(records.device_list_bytes(), list);
    assert_eq!(records.device_list_crypto().version(), 2);
}

#[test]
fn a_lower_version_is_refused() {
    let (_disk, profile) = Disk::new(ALICE_SEED);
    let alice = alice();
    let (doc, list) = (alice.identity_doc(2), alice.device_list(2));
    keep(&profile, &alice, &doc, &list).unwrap();

    let result = keep(
        &profile,
        &alice,
        &alice.identity_doc(1),
        &alice.device_list(1),
    );

    assert_eq!(
        result.err(),
        Some(SdkError::Store(StoreCause(StoreError::OwnRecord(
            OwnRecordError::OwnRecordsNotNewer
        ))))
    );
    assert_eq!(held(&profile, &alice).identity_doc_bytes(), doc);
}

#[test]
fn records_of_another_account_are_refused_and_nothing_is_stored() {
    let (_disk, profile) = Disk::new(ALICE_SEED);
    let bob = Person::new(BOB_SEED);
    let alice = alice();

    // Bob's records offered for Alice's account: they are not hers.
    let wrong_account = keep(&profile, &alice, &bob.identity_doc(1), &bob.device_list(1));
    assert_eq!(
        wrong_account.err(),
        Some(SdkError::OwnRecordInvalid(RecordCause(
            RecordError::WrongAccount
        )))
    );
    // Bob's account named on Alice's profile.
    let wrong_profile = keep(&profile, &bob, &bob.identity_doc(1), &bob.device_list(1));
    assert_eq!(
        wrong_profile.err(),
        Some(SdkError::Store(StoreCause(StoreError::Identity(
            IdentityError::AccountMismatch
        ))))
    );
    assert!(
        profile
            .published_records_crypto(&alice.account_id())
            .unwrap()
            .is_none()
    );
    assert_eq!(
        profile.published_records_crypto(&bob.account_id()).err(),
        Some(SdkError::Store(StoreCause(StoreError::Identity(
            IdentityError::AccountMismatch
        ))))
    );
}

#[test]
fn a_device_list_that_does_not_verify_under_the_identity_doc_is_refused() {
    let (_disk, profile) = Disk::new(ALICE_SEED);
    let (alice, bob) = (alice(), Person::new(BOB_SEED));

    let result = keep(
        &profile,
        &alice,
        &alice.identity_doc(1),
        &bob.device_list(1),
    );

    assert_eq!(
        result.err(),
        Some(SdkError::OwnRecordInvalid(RecordCause(
            RecordError::WrongAccount
        )))
    );
    assert!(
        profile
            .published_records_crypto(&alice.account_id())
            .unwrap()
            .is_none()
    );
}

#[test]
fn a_newer_identity_doc_with_another_post_quantum_key_is_refused() {
    let (_disk, profile) = Disk::new(ALICE_SEED);
    let (alice, bob) = (alice(), Person::new(BOB_SEED));
    keep(
        &profile,
        &alice,
        &alice.identity_doc(1),
        &alice.device_list(1),
    )
    .unwrap();

    // The account's identity key with another PQ key names another account
    // (spec section 3.13.7): refused at the `AccountId` step, before the pin
    // of the published key and before any signature.
    let swapped = alice.identity_doc_with_pq_key_of(&bob, 2);
    let list = alice.device_list_with_pq_key_of(&bob, 2);
    let result = keep(&profile, &alice, &swapped, &list);

    assert_eq!(
        result.err(),
        Some(SdkError::OwnRecordInvalid(RecordCause(
            RecordError::WrongAccount
        )))
    );
    assert_eq!(held(&profile, &alice).identity_doc_crypto().version(), 1);
}

/// Replaces the stored value with `record`, as an edit of the file would.
fn plant(profile: &Profile, record: &OwnRecords) {
    profile.database.delete(RECORD_NAME).unwrap();
    own_records::replace(&profile.database, None, record, Observed::NoBaseline).unwrap();
}

fn signed(version: u64, bytes: &[u8]) -> SignedRecord {
    SignedRecord::new(version, bytes.to_vec()).unwrap()
}

#[test]
fn a_stored_record_whose_signature_was_edited_no_longer_verifies() {
    let (_disk, profile) = Disk::new(ALICE_SEED);
    let alice = alice();
    let (doc, list) = (alice.identity_doc(1), alice.device_list(1));
    let mut edited = doc.clone();
    // The record ends with its format field (a tag byte and a one-byte
    // value), so the last signature byte is the third from the end.
    let last_signature_byte = edited.len() - 3;
    edited[last_signature_byte] ^= 1;
    plant(
        &profile,
        &OwnRecords::new(signed(1, &edited), signed(1, &list)),
    );

    let result = profile.published_records_crypto(&alice.account_id());

    assert_eq!(
        result.err(),
        Some(SdkError::OwnRecordInvalid(RecordCause(
            RecordError::InvalidSignature
        )))
    );
}

#[test]
fn a_stored_record_that_no_longer_verifies_is_refused_when_new_records_are_kept() {
    let (_disk, profile) = Disk::new(ALICE_SEED);
    let alice = alice();
    let (doc, list) = (alice.identity_doc(1), alice.device_list(1));
    let mut edited = doc.clone();
    // The record ends with its format field (a tag byte and a one-byte
    // value), so the last signature byte is the third from the end.
    let last_signature_byte = edited.len() - 3;
    edited[last_signature_byte] ^= 1;
    plant(
        &profile,
        &OwnRecords::new(signed(1, &edited), signed(1, &list)),
    );

    let result = keep(
        &profile,
        &alice,
        &alice.identity_doc(2),
        &alice.device_list(2),
    );

    assert_eq!(
        result.err(),
        Some(SdkError::OwnRecordInvalid(RecordCause(
            RecordError::InvalidSignature
        )))
    );
}

#[test]
fn a_stored_version_that_is_not_the_version_of_its_record_is_malformed() {
    let (_disk, profile) = Disk::new(ALICE_SEED);
    let alice = alice();
    let (doc, list) = (alice.identity_doc(1), alice.device_list(1));
    plant(
        &profile,
        &OwnRecords::new(signed(5, &doc), signed(1, &list)),
    );

    let result = profile.published_records_crypto(&alice.account_id());

    assert_eq!(
        result.err(),
        Some(SdkError::Store(StoreCause(StoreError::OwnRecord(
            OwnRecordError::OwnRecordsMalformed
        ))))
    );
}
