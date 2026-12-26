// SPDX-License-Identifier: AGPL-3.0-only
//! The username a contact is added by (`Profile::add_contact_from_entry_answers`, ADR 0030
//! section 1): it is kept with the contact record, outlives every record accepted for the
//! contact, is replaced by a later add by username, is never taken from a card and is never
//! stored by a refused add. The profile is a real `SQLCipher` file and every record is really
//! signed.

use pigeon_crypto::{account::AccountId, device_auth::DeviceAuthKey, handle::name::HandleName};
use pigeon_store::{
    contacts::{self, PlantedRow, plant_row_for_a_test},
    error::{ContactError, StoreError},
};

use super::{Disk, PUBLIC, alice, fixture::device, held, not_newer, revoked, signed_records};
use crate::{
    ContactDeviceChange,
    contacts::StoredContact,
    error::{SdkError, StoreCause},
    identifiers::AccountId as SdkAccountId,
    profile::Profile,
};

impl Profile {
    /// Test only: the username of the contact `account`, as the contact list reads it.
    pub(crate) fn contact_username(
        &self,
        account: &AccountId,
    ) -> Result<Option<HandleName>, SdkError> {
        let row = contacts::contact_row(&self.database, account)?;
        Ok(row.and_then(|row| row.username().cloned()))
    }

    /// Test only: replaces the stored username of the contact `account` by `username`, bytes that
    /// the store may never write, and leaves the rest of its record as it is.
    pub(crate) fn plant_contact_username_for_tests(&self, account: &AccountId, username: &[u8]) {
        let record = contacts::load(&self.database, account).unwrap().unwrap();
        let row = PlantedRow {
            username: username.to_vec(),
            ..PlantedRow::of(&record)
        };
        plant_row_for_a_test(&self.database, account, &row).unwrap();
    }
}

fn name(text: &str) -> HandleName {
    HandleName::normalize(text).unwrap()
}

fn add_by_username(
    profile: &Profile,
    person: &super::Person,
    (doc, list): (&[u8], &[u8]),
    username: &str,
) -> Result<StoredContact, SdkError> {
    profile
        .add_contact_from_entry_answers(&person.account_id(), &[(doc, list)], &name(username))
        .map(|(accepted, _)| accepted.contact)
}

fn add_by_card(
    profile: &Profile,
    person: &super::Person,
    (doc, list): (&[u8], &[u8]),
) -> Result<StoredContact, SdkError> {
    profile.add_contact_from_answers(&person.account_id(), &[(doc, list)])
}

fn username_of(profile: &Profile, person: &super::Person) -> Option<String> {
    held(profile, person).username().map(str::to_owned)
}

#[test]
fn a_contact_added_by_username_has_it_and_a_restart_reads_it_back() {
    let (disk, profile) = Disk::new();
    let alice = alice();
    let (doc, list) = signed_records(&alice, 1, 1);

    let added = add_by_username(&profile, &alice, (&doc, &list), "alice.a").unwrap();

    assert_eq!(added.username(), Some("alice.a"));
    assert_eq!(username_of(&profile, &alice).as_deref(), Some("alice.a"));
    let restarted = disk.open();
    assert_eq!(username_of(&restarted, &alice).as_deref(), Some("alice.a"));
    assert_eq!(
        restarted.contact_username(&alice.account_id()).unwrap(),
        Some(name("alice.a"))
    );
    assert!(
        restarted
            .is_correspondent_crypto(&alice.account_id())
            .unwrap()
    );
}

#[test]
fn a_contact_added_by_card_has_no_username() {
    let (disk, profile) = Disk::new();
    let alice = alice();
    let (doc, list) = signed_records(&alice, 1, 1);

    let added = add_by_card(&profile, &alice, (&doc, &list)).unwrap();

    assert_eq!(added.username(), None);
    assert_eq!(username_of(&disk.open(), &alice), None);
    assert_eq!(profile.contact_username(&alice.account_id()).unwrap(), None);
}

#[test]
fn an_account_with_no_contact_has_no_username() {
    let (_disk, profile) = Disk::new();

    assert_eq!(
        profile.contact_username(&alice().account_id()).unwrap(),
        None
    );
}

#[test]
fn an_add_by_card_after_an_add_by_username_keeps_the_username() {
    let (_disk, profile) = Disk::new();
    let alice = alice();
    let (doc, list) = signed_records(&alice, 1, 1);
    add_by_username(&profile, &alice, (&doc, &list), "alice.a").unwrap();
    let newer = alice.device_list(2, &alice.first_devices());

    let again = add_by_card(&profile, &alice, (&doc, &newer)).unwrap();

    assert_eq!(again.username(), Some("alice.a"));
    assert_eq!(username_of(&profile, &alice).as_deref(), Some("alice.a"));
    assert_eq!(held(&profile, &alice).device_list_crypto().version(), 2);
}

#[test]
fn a_newer_record_accepted_for_the_contact_keeps_the_username() {
    let (disk, profile) = Disk::new();
    let alice = alice();
    let (doc, list) = signed_records(&alice, 1, 1);
    add_by_username(&profile, &alice, (&doc, &list), "alice.a").unwrap();
    let newer_doc = alice.identity_doc(2, &[PUBLIC]);
    let newer_list = alice.device_list(3, &alice.first_devices());

    profile
        .accept_contact_crypto(&alice.account_id(), &newer_doc, &newer_list)
        .unwrap();

    let stored = held(&disk.open(), &alice);
    assert_eq!(stored.identity_doc_crypto().version(), 2);
    assert_eq!(stored.device_list_crypto().version(), 3);
    assert_eq!(stored.username(), Some("alice.a"));
}

#[test]
fn an_add_by_another_username_replaces_it_and_the_same_username_writes_nothing_new() {
    let (disk, profile) = Disk::new();
    let alice = alice();
    let (doc, list) = signed_records(&alice, 1, 1);
    add_by_username(&profile, &alice, (&doc, &list), "alice.a").unwrap();

    add_by_username(&profile, &alice, (&doc, &list), "alice.b").unwrap();
    assert_eq!(
        username_of(&disk.open(), &alice).as_deref(),
        Some("alice.b")
    );

    let before = contacts::load(&profile.database, &alice.account_id()).unwrap();
    add_by_username(&profile, &alice, (&doc, &list), "alice.b").unwrap();
    let after = contacts::load(&profile.database, &alice.account_id()).unwrap();
    assert!(after.is_some() && after == before);
}

#[test]
fn a_contact_a_first_message_stored_gets_the_username_and_keeps_its_pin_and_records() {
    let (_disk, profile) = Disk::new();
    let alice = alice();
    let (doc, list) = signed_records(&alice, 2, 3);
    let from_first_message = profile
        .accept_contact_crypto(&alice.account_id(), &doc, &list)
        .unwrap();
    assert_eq!(from_first_message.username(), None);

    let added = add_by_username(&profile, &alice, (&doc, &list), "alice.a").unwrap();

    assert_eq!(added.username(), Some("alice.a"));
    assert_eq!(
        added.identity_pq_crypto().as_bytes(),
        from_first_message.identity_pq_crypto().as_bytes()
    );
    assert_eq!(held(&profile, &alice).device_list_crypto().version(), 3);
    assert!(
        profile
            .is_correspondent_crypto(&alice.account_id())
            .unwrap()
    );
}

#[test]
fn a_refused_add_by_username_stores_no_username() {
    let (_disk, profile) = Disk::new();
    let alice = alice();
    let (doc, list) = signed_records(&alice, 2, 3);
    profile
        .accept_contact_crypto(&alice.account_id(), &doc, &list)
        .unwrap();
    let lower_doc = alice.identity_doc(1, &[PUBLIC]);
    let newer = alice.device_list(4, &alice.first_devices());

    let added = add_by_username(&profile, &alice, (&lower_doc, &newer), "alice.a");

    assert_eq!(added.err(), Some(not_newer(1, 2)));
    let stored = held(&profile, &alice);
    assert_eq!(
        stored.device_list_crypto().version(),
        4,
        "what the list taught stays"
    );
    assert_eq!(stored.username(), None);
}

#[test]
fn a_contact_deleted_and_added_by_card_has_no_username_of_the_old_contact() {
    let (_disk, profile) = Disk::new();
    let alice = alice();
    let (doc, list) = signed_records(&alice, 1, 1);
    add_by_username(&profile, &alice, (&doc, &list), "alice.a").unwrap();
    profile.delete_contact(&alice.account_id()).unwrap();
    assert_eq!(profile.contact_username(&alice.account_id()).unwrap(), None);

    let again = add_by_card(&profile, &alice, (&doc, &list)).unwrap();

    assert_eq!(again.username(), None);
}

#[test]
fn a_stored_username_that_is_not_canonical_makes_the_contact_unreadable() {
    let (_disk, profile) = Disk::new();
    let alice = alice();
    let (doc, list) = signed_records(&alice, 1, 1);
    add_by_username(&profile, &alice, (&doc, &list), "alice.a").unwrap();
    profile.plant_contact_username_for_tests(&alice.account_id(), b"Alice");

    let malformed = SdkError::Store(StoreCause(StoreError::Contact(
        ContactError::ContactMalformed,
    )));
    assert_eq!(
        profile.contact_crypto(&alice.account_id()).err(),
        Some(malformed.clone())
    );
    assert_eq!(
        profile.contact_username(&alice.account_id()).err(),
        Some(malformed)
    );
}

#[test]
fn a_new_username_for_a_contact_with_a_revoked_key_and_a_guard_rewrites_only_the_name() {
    let (_disk, profile) = Disk::new();
    let alice = alice();
    let (key, other) = (
        DeviceAuthKey::generate_for_tests().unwrap(),
        pigeon_crypto::mothers::device_auth_public_key(),
    );
    let doc = alice.identity_doc(1, &[PUBLIC]);
    let mut listing = alice.two_devices(&key);
    listing.add(device(3), other).unwrap();
    let account = alice.account_id();
    // Version 6 lists both keys, version 4 teaches that the first is revoked, and version 8
    // omits the second, so the record holds a revoked key and a reload guard.
    let list = alice.device_list(8, &alice.first_devices());
    for accepted in [
        alice.device_list(6, &listing),
        alice.device_list(4, &revoked(&alice, &key)),
        list.clone(),
    ] {
        profile
            .accept_contact_crypto(&account, &doc, &accepted)
            .unwrap();
    }
    add_by_username(&profile, &alice, (&doc, &list), "alice.a").unwrap();
    let before = contacts::load(&profile.database, &account)
        .unwrap()
        .unwrap();
    assert_eq!(before.revoked_keys().len(), 1, "the revoked key");
    assert!(before.reload_state().guard().is_some());
    let removed = || {
        let changes = profile.contact_device_changes(SdkAccountId::from_crypto(account));
        changes.unwrap().first().map(ContactDeviceChange::count)
    };
    assert_eq!(removed(), Some(1), "the revoked key");

    add_by_username(&profile, &alice, (&doc, &list), "alice.b").unwrap();

    let after = contacts::load(&profile.database, &account)
        .unwrap()
        .unwrap();
    assert_eq!(after.username().map(HandleName::as_str), Some("alice.b"));
    assert_eq!(after.reload_state(), before.reload_state());
    for (kept, stored) in [
        (before.identity_doc(), after.identity_doc()),
        (before.device_list(), after.device_list()),
    ] {
        assert_eq!(stored.version(), kept.version());
        assert_eq!(stored.bytes(), kept.bytes());
    }
    assert_eq!(removed(), Some(1), "a new label raises no device notice");
}
