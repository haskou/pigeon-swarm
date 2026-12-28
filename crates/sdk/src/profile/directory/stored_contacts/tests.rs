// SPDX-License-Identifier: AGPL-3.0-only
//! The contacts of a real profile: a `SQLCipher` file in a temporary
//! directory, Argon2id at its production cost, accounts and records really
//! signed. A restart is the profile dropped and opened again from its file.

mod accept;
mod compaction;
mod contact_add;
mod fixture;
mod revoked_keys;
mod username;

use std::path::PathBuf;

use pigeon_crypto::{
    device_auth::DeviceAuthKey, error::RecordError, identity_records::device_list::DeviceSet,
};
use pigeon_proto::directory::RecordKind;
use pigeon_store::{
    contacts,
    error::{ContactError, StoreError},
};

use self::fixture::{ALICE_SEED, BOB_SEED, OTHER, PUBLIC, Person, device};
use crate::{
    error::{RecordCause, SdkError, StoreCause},
    hook_slot::{self, Armed, Hook, HookSlot},
    peer::PeerPins,
    profile::Profile,
};

thread_local! {
    /// What runs between the decision on the answers of an acceptance and the
    /// store of the contact they make (see `before_fold_store`); empty unless a
    /// test sets it.
    static BEFORE_FOLD_STORE: HookSlot<Hook> = const { hook_slot::empty() };
    /// What runs between the commit of the fetched contact and the transaction that accepts its
    /// account (see `before_accept_commit`); empty unless a test sets it.
    static BEFORE_ACCEPT_COMMIT: HookSlot<Hook> = const { hook_slot::empty() };
}

/// Runs the acceptance hook of this test, if it set one.
pub(super) fn run_before_accept_commit_hook() {
    hook_slot::run(&BEFORE_ACCEPT_COMMIT, |hook| hook());
}

/// Sets the acceptance hook of this test until the returned guard is dropped.
pub(in crate::profile) fn set_before_accept_commit(hook: impl FnMut() + 'static) -> Armed<Hook> {
    hook_slot::arm(&BEFORE_ACCEPT_COMMIT, Box::new(hook))
}

/// Runs the hook of this test, if it set one (see [`hook_slot::run`]: a hook
/// that makes another handle accept records reaches this function again and
/// finds none).
pub(super) fn run_before_fold_store_hook() {
    hook_slot::run(&BEFORE_FOLD_STORE, |hook| hook());
}

/// Sets the hook of this test until the returned guard is dropped.
fn set_before_fold_store(hook: impl FnMut() + 'static) -> Armed<Hook> {
    hook_slot::arm(&BEFORE_FOLD_STORE, Box::new(hook))
}

const OWNER_SEED: &[u8] = pigeon_crypto::mothers::provisioning_b();
const PASSWORD: &str = "contacts test password";

/// A profile file that can be opened again.
struct Disk {
    _directory: tempfile::TempDir,
    path: PathBuf,
}

impl Disk {
    fn new() -> (Self, Profile) {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("profile.db");
        let disk = Self {
            _directory: directory,
            path,
        };
        // The first open makes the profile: no other handle is open yet, so it
        // takes the single-open lock, under which the key file of a new
        // profile is written.
        let profile = Profile::open_or_create(&disk.path, PASSWORD.as_bytes(), OWNER_SEED).unwrap();
        (disk, profile)
    }

    /// Opens the profile from its file: a start of the application.
    ///
    /// The handle that made the disk may still be open, so this one plays
    /// another process on the file and skips the single-open lock.
    fn open(&self) -> Profile {
        Profile::sharing_the_file(|| {
            Profile::open_or_create(&self.path, PASSWORD.as_bytes(), OWNER_SEED)
        })
        .unwrap()
    }
}

fn alice() -> Person {
    Person::new(ALICE_SEED)
}

fn revoked(person: &Person, second: &DeviceAuthKey) -> DeviceSet {
    let mut devices = person.two_devices(second);
    devices.revoke(&second.public_key().unwrap()).unwrap();
    devices
}

fn not_newer(received: u64, known: u64) -> SdkError {
    SdkError::PeerRecord(RecordCause(RecordError::NotNewer { received, known }))
}

fn equivocation(kind: RecordKind) -> SdkError {
    SdkError::PeerEquivocation {
        kind: crate::identifiers::RecordKind::from_proto(kind),
    }
}

/// Accepts version `doc_version` and `list_version` of Alice's records.
fn accept(
    profile: &Profile,
    alice: &Person,
    doc_version: u64,
    list_version: u64,
) -> Result<crate::StoredContact, SdkError> {
    profile.accept_contact_crypto(
        &alice.account_id(),
        &alice.identity_doc(doc_version, &[PUBLIC]),
        &alice.device_list(list_version, &alice.first_devices()),
    )
}

/// Alice's `IdentityDoc` of `doc_version` and `DeviceList` of `list_version`,
/// signed once. Signing is randomized, so a record signed again for the same
/// version is another record: a test that needs the same record twice keeps
/// these bytes.
fn signed_records(alice: &Person, doc_version: u64, list_version: u64) -> (Vec<u8>, Vec<u8>) {
    (
        alice.identity_doc(doc_version, &[PUBLIC]),
        alice.device_list(list_version, &alice.first_devices()),
    )
}

fn held(profile: &Profile, person: &Person) -> crate::StoredContact {
    profile
        .contact_crypto(&person.account_id())
        .unwrap()
        .expect("a stored contact")
}

#[test]
fn a_profile_with_no_contact_has_none() {
    let (_disk, profile) = Disk::new();
    assert!(
        profile
            .contact_crypto(&alice().account_id())
            .unwrap()
            .is_none()
    );
}

#[test]
fn a_first_contact_is_pinned_to_the_key_of_its_identity_doc() {
    let (_disk, profile) = Disk::new();
    let alice = alice();

    let accepted = accept(&profile, &alice, 1, 1).unwrap();

    let expected_key = alice.account.identity_pq().unwrap().public_key().unwrap();
    assert_eq!(
        accepted.identity_pq_crypto().as_bytes(),
        expected_key.as_bytes()
    );
    assert_eq!(
        held(&profile, &alice).identity_pq_crypto().as_bytes(),
        expected_key.as_bytes()
    );
}

#[test]
fn a_contact_is_the_same_after_a_restart() {
    let (disk, profile) = Disk::new();
    let alice = alice();
    let doc = alice.identity_doc(2, &[PUBLIC]);
    let list = alice.device_list(3, &alice.first_devices());
    profile
        .accept_contact_crypto(&alice.account_id(), &doc, &list)
        .unwrap();
    let before = held(&profile, &alice);
    drop(profile);

    let reopened = disk.open();
    let after = held(&reopened, &alice);

    assert_eq!(after.identity_doc_crypto().version(), 2);
    assert_eq!(after.device_list_crypto().version(), 3);
    assert_eq!(
        after.identity_pq_crypto().as_bytes(),
        before.identity_pq_crypto().as_bytes()
    );
    assert_eq!(after.device_list_crypto(), before.device_list_crypto());
    assert_eq!(after.identity_doc_crypto(), before.identity_doc_crypto());
}

#[test]
fn the_records_a_contact_hands_back_are_the_bytes_that_were_accepted() {
    let (disk, profile) = Disk::new();
    let alice = alice();
    let doc = alice.identity_doc(2, &[PUBLIC]);
    let list = alice.device_list(3, &alice.first_devices());
    profile
        .accept_contact_crypto(&alice.account_id(), &doc, &list)
        .unwrap();
    drop(profile);

    let record = contacts::load(&disk.open().database, &alice.account_id())
        .unwrap()
        .unwrap();

    assert_eq!(record.identity_doc().bytes(), doc);
    assert_eq!(record.device_list().bytes(), list);
    assert_eq!(record.identity_doc().version(), 2);
    assert_eq!(record.device_list().version(), 3);
}

#[test]
fn a_newer_record_replaces_the_stored_one() {
    let (disk, profile) = Disk::new();
    let alice = alice();
    accept(&profile, &alice, 1, 1).unwrap();

    accept(&profile, &alice, 2, 5).unwrap();

    assert_eq!(held(&profile, &alice).identity_doc_crypto().version(), 2);
    drop(profile);
    let reopened = held(&disk.open(), &alice);
    assert_eq!(reopened.identity_doc_crypto().version(), 2);
    assert_eq!(reopened.device_list_crypto().version(), 5);
}

#[test]
fn the_same_records_again_are_accepted_and_change_nothing() {
    let (_disk, profile) = Disk::new();
    let alice = alice();
    let doc = alice.identity_doc(2, &[PUBLIC]);
    let list = alice.device_list(2, &alice.first_devices());
    profile
        .accept_contact_crypto(&alice.account_id(), &doc, &list)
        .unwrap();
    let before = contacts::load(&profile.database, &alice.account_id()).unwrap();

    profile
        .accept_contact_crypto(&alice.account_id(), &doc, &list)
        .unwrap();

    let after = contacts::load(&profile.database, &alice.account_id()).unwrap();
    assert!(after.is_some() && after == before);
}

#[test]
fn contacts_are_kept_per_account() {
    let (_disk, profile) = Disk::new();
    let (alice, bob) = (alice(), Person::new(BOB_SEED));
    accept(&profile, &alice, 4, 4).unwrap();
    profile
        .accept_contact_crypto(
            &bob.account_id(),
            &bob.identity_doc(9, &[PUBLIC]),
            &bob.device_list(8, &bob.first_devices()),
        )
        .unwrap();

    assert_eq!(held(&profile, &alice).identity_doc_crypto().version(), 4);
    assert_eq!(held(&profile, &bob).identity_doc_crypto().version(), 9);
    assert_eq!(held(&profile, &bob).device_list_crypto().version(), 8);
}

// Rollback

#[test]
fn an_older_record_is_refused_after_a_restart_and_the_stored_one_stays() {
    let (disk, profile) = Disk::new();
    let alice = alice();
    let (doc, list) = signed_records(&alice, 3, 3);
    profile
        .accept_contact_crypto(&alice.account_id(), &doc, &list)
        .unwrap();
    drop(profile);
    let reopened = disk.open();
    let (older_doc, older_list) = signed_records(&alice, 2, 2);

    let with_older_doc = reopened.accept_contact_crypto(&alice.account_id(), &older_doc, &list);
    let with_older_list = reopened.accept_contact_crypto(&alice.account_id(), &doc, &older_list);

    assert_eq!(with_older_doc.err(), Some(not_newer(2, 3)));
    assert_eq!(with_older_list.err(), Some(not_newer(2, 3)));
    let still = held(&reopened, &alice);
    assert_eq!(
        (
            still.identity_doc_crypto().version(),
            still.device_list_crypto().version()
        ),
        (3, 3)
    );
}

#[test]
fn a_newer_identity_doc_with_an_older_list_stores_neither() {
    let (_disk, profile) = Disk::new();
    let alice = alice();
    accept(&profile, &alice, 3, 3).unwrap();

    let outcome = accept(&profile, &alice, 4, 2);

    assert_eq!(outcome.err(), Some(not_newer(2, 3)));
    assert_eq!(held(&profile, &alice).identity_doc_crypto().version(), 3);
}

#[test]
fn an_older_device_list_is_refused_by_a_reloaded_contact() {
    let (disk, profile) = Disk::new();
    let alice = alice();
    let (doc, list) = signed_records(&alice, 3, 5);
    profile
        .accept_contact_crypto(&alice.account_id(), &doc, &list)
        .unwrap();
    drop(profile);
    let reopened = disk.open();

    let old_list = alice.device_list(4, &alice.first_devices());
    let outcome = reopened.accept_contact_crypto(&alice.account_id(), &doc, &old_list);

    assert_eq!(outcome.err(), Some(not_newer(4, 5)));
}

#[test]
fn an_older_identity_doc_is_refused_by_a_reloaded_contact() {
    let (disk, profile) = Disk::new();
    let alice = alice();
    let (doc, list) = signed_records(&alice, 4, 4);
    profile
        .accept_contact_crypto(&alice.account_id(), &doc, &list)
        .unwrap();
    drop(profile);
    let reopened = disk.open();

    let old_doc = alice.identity_doc(3, &[PUBLIC]);
    let outcome = reopened.accept_contact_crypto(&alice.account_id(), &old_doc, &list);

    assert_eq!(outcome.err(), Some(not_newer(3, 4)));
}

#[test]
fn a_device_revoked_in_the_stored_list_is_not_brought_back_by_an_old_list() {
    let (disk, profile) = Disk::new();
    let alice = alice();
    let second = DeviceAuthKey::generate_for_tests().unwrap();
    let doc = alice.identity_doc(1, &[PUBLIC]);
    profile
        .accept_contact_crypto(
            &alice.account_id(),
            &doc,
            &alice.device_list(2, &revoked(&alice, &second)),
        )
        .unwrap();
    drop(profile);
    let reopened = disk.open();

    // A node serves the list from before the revocation: the signatures are
    // good, only the version tells it is old, and it teaches nothing.
    let stale_list = alice.device_list(1, &alice.two_devices(&second));
    let outcome = reopened.accept_contact_crypto(&alice.account_id(), &doc, &stale_list);

    assert_eq!(outcome.err(), Some(not_newer(1, 2)));
    assert!(
        held(&reopened, &alice)
            .device_list_crypto()
            .active_device(device(2))
            .is_none()
    );
}

#[test]
fn the_records_a_node_serves_again_are_accepted_by_a_reloaded_contact() {
    let (disk, profile) = Disk::new();
    let alice = alice();
    let (doc, list) = (
        alice.identity_doc(2, &[PUBLIC]),
        alice.device_list(2, &alice.first_devices()),
    );
    profile
        .accept_contact_crypto(&alice.account_id(), &doc, &list)
        .unwrap();
    drop(profile);
    let reopened = disk.open();

    let contact = reopened
        .accept_contact_crypto(&alice.account_id(), &doc, &list)
        .unwrap();

    assert_eq!(contact.identity_doc_crypto().version(), 2);
    assert_eq!(contact.device_list_crypto().version(), 2);
}

#[test]
fn a_newer_pair_of_records_is_accepted_and_replaces_the_held_pair() {
    let (_disk, profile) = Disk::new();
    let alice = alice();
    accept(&profile, &alice, 1, 1).unwrap();
    let (doc, list) = (
        alice.identity_doc(2, &[PUBLIC, OTHER]),
        alice.device_list(2, &alice.first_devices()),
    );

    let contact = profile
        .accept_contact_crypto(&alice.account_id(), &doc, &list)
        .unwrap();

    assert_eq!(contact.identity_doc_crypto().version(), 2);
    assert_eq!(held(&profile, &alice).identity_doc_crypto().version(), 2);
}

#[tokio::test]
async fn the_bytes_a_resolved_peer_hands_back_are_accepted_and_stored_as_the_contact() {
    let (_disk, profile) = Disk::new();
    let alice = alice();
    let (doc, list) = signed_records(&alice, 1, 1);

    let peer = alice
        .served(&doc, &list)
        .resolve_with(&alice.account_id(), 1, &PeerPins::default())
        .await
        .unwrap();
    let accepted = profile
        .accept_contact_crypto(
            &alice.account_id(),
            peer.identity_doc_bytes(),
            peer.device_list_bytes(),
        )
        .unwrap();

    assert_eq!(peer.identity_doc_bytes(), doc);
    assert_eq!(peer.device_list_bytes(), list);
    assert_eq!(accepted.identity_doc_crypto().version(), 1);
    assert_eq!(
        accepted.identity_pq_crypto(),
        peer.account_keys().identity_pq_public_key()
    );
    let stored = held(&profile, &alice);
    assert_eq!(stored.identity_doc_crypto().version(), 1);
    assert_eq!(stored.device_list_crypto().version(), 1);
    assert_eq!(stored.identity_pq_crypto(), accepted.identity_pq_crypto());
}

// Equivocation

#[test]
fn another_identity_doc_at_the_stored_version_is_an_equivocation_after_a_restart() {
    let (disk, profile) = Disk::new();
    let alice = alice();
    accept(&profile, &alice, 2, 2).unwrap();
    drop(profile);
    let reopened = disk.open();

    let outcome = reopened.accept_contact_crypto(
        &alice.account_id(),
        &alice.identity_doc(2, &[PUBLIC, OTHER]),
        &alice.device_list(2, &alice.first_devices()),
    );

    assert_eq!(outcome.err(), Some(equivocation(RecordKind::IdentityDoc)));
    assert_eq!(
        held(&reopened, &alice)
            .identity_doc_crypto()
            .network_ids()
            .len(),
        1
    );
}

#[test]
fn another_device_list_at_the_stored_version_that_teaches_nothing_is_refused_after_a_restart() {
    let (disk, profile) = Disk::new();
    let alice = alice();
    let (doc, list) = signed_records(&alice, 2, 2);
    profile
        .accept_contact_crypto(&alice.account_id(), &doc, &list)
        .unwrap();
    drop(profile);
    let reopened = disk.open();

    let other_list = alice.device_list(
        2,
        &alice.two_devices(&DeviceAuthKey::generate_for_tests().unwrap()),
    );
    let outcome = reopened.accept_contact_crypto(&alice.account_id(), &doc, &other_list);

    // The fork adds a device and revokes none: the stale step learns nothing, so
    // no signature is checked and nothing frames the account (ADR 0011 section
    // 2.6, merge list, point 6.2).
    assert_eq!(outcome.err(), Some(not_newer(2, 2)));
    assert_eq!(
        held(&reopened, &alice)
            .device_list_crypto()
            .devices()
            .active()
            .len(),
        1
    );
}

#[test]
fn another_identity_doc_at_the_stored_version_is_reported_with_the_list_still_routed() {
    let (disk, profile) = Disk::new();
    let alice = alice();
    let (doc, list) = signed_records(&alice, 2, 2);
    profile
        .accept_contact_crypto(&alice.account_id(), &doc, &list)
        .unwrap();
    drop(profile);
    let reopened = disk.open();
    let other_doc = alice.identity_doc(2, &[PUBLIC, OTHER]);

    let outcome = reopened.accept_contact_crypto(&alice.account_id(), &other_doc, &list);

    assert_eq!(outcome.err(), Some(equivocation(RecordKind::IdentityDoc)));
}

// Pin, account and damage

#[test]
fn an_identity_doc_with_another_pq_key_is_refused_after_a_restart() {
    let (disk, profile) = Disk::new();
    let (alice, bob) = (alice(), Person::new(BOB_SEED));
    accept(&profile, &alice, 1, 1).unwrap();
    drop(profile);
    let reopened = disk.open();

    let outcome = reopened.accept_contact_crypto(
        &alice.account_id(),
        &alice.identity_doc_with_pq_key_of(&bob, 2),
        &alice.device_list(2, &alice.first_devices()),
    );

    // Her identity key with another PQ key names another account (spec
    // section 3.13.7): refused at the `AccountId` step, before the pin.
    assert_eq!(
        outcome.err(),
        Some(SdkError::PeerRecord(RecordCause(RecordError::WrongAccount)))
    );
    assert_eq!(held(&reopened, &alice).identity_doc_crypto().version(), 1);
}

#[test]
fn records_of_another_account_are_not_stored() {
    let (_disk, profile) = Disk::new();
    let (alice, bob) = (alice(), Person::new(BOB_SEED));

    let outcome = profile.accept_contact_crypto(
        &bob.account_id(),
        &alice.identity_doc(1, &[PUBLIC]),
        &alice.device_list(1, &alice.first_devices()),
    );

    assert_eq!(
        outcome.err(),
        Some(SdkError::PeerRecord(RecordCause(RecordError::WrongAccount)))
    );
    assert!(profile.contact_crypto(&bob.account_id()).unwrap().is_none());
}

#[test]
fn a_record_with_a_broken_signature_is_not_stored() {
    let (_disk, profile) = Disk::new();
    let alice = alice();
    let mut doc = alice.identity_doc(1, &[PUBLIC]);
    if let Some(last) = doc.last_mut() {
        *last ^= 1;
    }

    let outcome = profile.accept_contact_crypto(
        &alice.account_id(),
        &doc,
        &alice.device_list(1, &alice.first_devices()),
    );

    assert!(outcome.is_err());
    assert!(
        profile
            .contact_crypto(&alice.account_id())
            .unwrap()
            .is_none()
    );
}

/// Overwrites the stored record of Alice, which is the only one, by
/// `damage(record)` straight in the database file.
fn damage_stored_record(profile: &Profile, damage: impl FnOnce(&mut Vec<u8>)) {
    let names = profile.database.names_with_prefix("contact.v1.").unwrap();
    assert_eq!(names.len(), 1);
    let mut record = profile.database.get(&names[0]).unwrap().unwrap().to_vec();
    damage(&mut record);
    pigeon_store::contacts::plant_bytes_for_a_test(&profile.database, &names[0], &record).unwrap();
}

#[test]
fn a_stored_record_that_was_edited_does_not_load_and_is_not_replaced() {
    let (disk, profile) = Disk::new();
    let alice = alice();
    accept(&profile, &alice, 1, 1).unwrap();
    // The record ends with the `DeviceList` and the guard byte (no revoked
    // key): the byte before the guard byte is inside the `DeviceList`, whose
    // signature then no longer holds.
    damage_stored_record(&profile, |record| {
        let list_end = record.len() - 2;
        record[list_end] ^= 1;
    });
    drop(profile);
    let reopened = disk.open();

    let loaded = reopened.contact_crypto(&alice.account_id());
    let replaced = accept(&reopened, &alice, 2, 2);

    assert!(matches!(loaded, Err(SdkError::PeerRecord(_))));
    assert!(matches!(replaced, Err(SdkError::PeerRecord(_))));
}

#[test]
fn a_stored_version_that_is_not_the_version_of_its_record_does_not_load() {
    let (disk, profile) = Disk::new();
    let alice = alice();
    accept(&profile, &alice, 1, 1).unwrap();
    // Byte 8 is the last byte of the stored `IdentityDoc` version.
    damage_stored_record(&profile, |record| record[8] = 9);
    drop(profile);

    let loaded = disk.open().contact_crypto(&alice.account_id());

    assert_eq!(
        loaded.err(),
        Some(SdkError::Store(StoreCause(StoreError::Contact(
            ContactError::ContactMalformed
        ))))
    );
}

#[test]
fn a_second_handle_of_the_profile_sees_what_the_first_accepted() {
    let (disk, profile) = Disk::new();
    let alice = alice();
    let second = disk.open();

    accept(&profile, &alice, 3, 3).unwrap();
    let from_older_view = accept(&second, &alice, 2, 2);

    assert_eq!(from_older_view.err(), Some(not_newer(2, 3)));
    assert_eq!(held(&second, &alice).identity_doc_crypto().version(), 3);
}

#[test]
fn the_store_cap_for_a_signed_record_is_the_protocol_cap() {
    assert_eq!(
        pigeon_store::contacts::MAX_SIGNED_RECORD_BYTES,
        pigeon_proto::identity_records::MAX_RECORD_BYTES
    );
}

impl Profile {
    /// Stores `row` as the kept nodes of `account_id` with no check, for a test of a damaged row.
    pub(crate) fn plant_kept_nodes_for_tests(
        &self,
        account_id: &pigeon_crypto::account::AccountId,
        row: &[u8],
    ) {
        pigeon_store::kept_nodes::plant_row_for_a_test(&self.database, account_id, row).unwrap();
    }
}
