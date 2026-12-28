// SPDX-License-Identifier: AGPL-3.0-only
//! Adding a contact from the answers of a card's nodes
//! (`Profile::add_contact_from_answers`, ADR 0021 section 2.5, ADR 0011 section
//! 2.6): the contact is stored first and becomes a correspondent in a second
//! transaction, only when no answer was refused (an account marked changed: `accept.rs`).
//! The profile is a real `SQLCipher` file and every record is really signed.

use std::{cell::Cell, fmt::Write as _, rc::Rc};

use pigeon_crypto::account::AccountId;
use pigeon_proto::identity_records::{DeviceList, IdentityDoc, Signed};
use pigeon_store::{
    contacts, correspondents,
    error::{ContactError, StoreError},
};

use super::{
    Disk, PUBLIC, alice, fixture::Person, held, not_newer, set_before_fold_store, signed_records,
};
use crate::test_broken_records::{BOTH_PARTS, broken};
use crate::{
    contacts::StoredContact,
    error::{SdkError, StoreCause},
    profile::Profile,
};

const MALFORMED_CORRESPONDENT: [u8; 3] = [2, 1, 0];

/// The name the store keeps the correspondent record of `account` under.
fn correspondent_record_name(account: &AccountId) -> String {
    let digits = account
        .as_bytes()
        .iter()
        .fold(String::new(), |mut text, byte| {
            write!(text, "{byte:02x}").unwrap();
            text
        });
    format!("correspondent.v1.{digits}")
}

fn add(
    profile: &Profile,
    person: &Person,
    identity_doc: &[u8],
    device_list: &[u8],
) -> Result<StoredContact, SdkError> {
    profile.add_contact_from_answers(&person.account_id(), &[(identity_doc, device_list)])
}

/// Neither a contact nor a correspondent is stored for `person`.
fn assert_nothing_stored(profile: &Profile, person: &Person) {
    let account = person.account_id();
    assert!(
        profile.contact_crypto(&account).unwrap().is_none(),
        "no contact"
    );
    assert!(
        !profile.is_correspondent_crypto(&account).unwrap(),
        "no correspondent"
    );
}

#[test]
fn adding_a_new_contact_stores_it_and_makes_it_a_correspondent() {
    let (_disk, profile) = Disk::new();
    let alice = alice();
    let (doc, list) = signed_records(&alice, 1, 1);
    assert!(
        !profile
            .is_correspondent_crypto(&alice.account_id())
            .unwrap()
    );

    let added = add(&profile, &alice, &doc, &list).unwrap();

    let stored = held(&profile, &alice);
    assert_eq!(added.device_list_crypto(), stored.device_list_crypto());
    assert_eq!(added.identity_doc_crypto(), stored.identity_doc_crypto());
    assert!(
        profile
            .is_correspondent_crypto(&alice.account_id())
            .unwrap()
    );
    // The record says that the account is accepted and how: neither a card nor a lookup here.
    let record = profile
        .database
        .get(&correspondent_record_name(&alice.account_id()))
        .unwrap();
    assert_eq!(
        record.as_deref().map(Vec::as_slice),
        Some([2_u8, 4].as_slice())
    );
}

#[test]
fn adding_the_same_contact_again_changes_nothing() {
    let (_disk, profile) = Disk::new();
    let alice = alice();
    let (doc, list) = signed_records(&alice, 1, 1);
    add(&profile, &alice, &doc, &list).unwrap();
    let before = contacts::load(&profile.database, &alice.account_id()).unwrap();

    add(&profile, &alice, &doc, &list).unwrap();

    let after = contacts::load(&profile.database, &alice.account_id()).unwrap();
    assert!(after.is_some() && after == before);
    assert!(
        profile
            .is_correspondent_crypto(&alice.account_id())
            .unwrap()
    );
}

#[test]
fn an_identity_doc_whose_signature_does_not_verify_stores_nothing() {
    let (_disk, profile) = Disk::new();
    let alice = alice();
    let (doc, list) = signed_records(&alice, 1, 1);
    for part in BOTH_PARTS {
        // The key and so the account hash are intact: only a signature check
        // can refuse this record.
        let mut signed = Signed::<IdentityDoc>::decode(&doc).unwrap();
        signed.signature = broken(&signed.signature, part);

        let added = add(&profile, &alice, &signed.encode().unwrap(), &list);

        assert!(
            matches!(added, Err(SdkError::PeerRecord(_))),
            "{:?}",
            added.err()
        );
        assert_nothing_stored(&profile, &alice);
    }
}

#[test]
fn a_device_list_whose_signature_does_not_verify_stores_nothing() {
    let (_disk, profile) = Disk::new();
    let alice = alice();
    let (doc, list) = signed_records(&alice, 1, 1);
    for part in BOTH_PARTS {
        let mut signed = Signed::<DeviceList>::decode(&list).unwrap();
        signed.signature = broken(&signed.signature, part);

        let added = add(&profile, &alice, &doc, &signed.encode().unwrap());

        assert!(
            matches!(added, Err(SdkError::PeerRecord(_))),
            "{:?}",
            added.err()
        );
        assert_nothing_stored(&profile, &alice);
    }
}

#[test]
fn records_of_another_account_store_nothing_for_either_account() {
    let (_disk, profile) = Disk::new();
    let (alice, bob) = (alice(), Person::new(super::BOB_SEED));
    let (bob_doc, bob_list) = signed_records(&bob, 1, 1);

    let added = add(&profile, &alice, &bob_doc, &bob_list);

    assert!(
        matches!(added, Err(SdkError::PeerRecord(_))),
        "{:?}",
        added.err()
    );
    assert_nothing_stored(&profile, &alice);
    assert_nothing_stored(&profile, &bob);
}

#[test]
fn a_failed_correspondent_write_leaves_the_new_contact_as_one_that_was_only_looked_up() {
    let (_disk, profile) = Disk::new();
    let alice = alice();
    let (doc, list) = signed_records(&alice, 1, 1);
    let name = correspondent_record_name(&alice.account_id());
    correspondents::plant_row_for_a_test(
        &profile.database,
        &alice.account_id(),
        &MALFORMED_CORRESPONDENT,
    )
    .unwrap();

    let added = add(&profile, &alice, &doc, &list);

    assert_eq!(
        added.err(),
        Some(SdkError::Store(StoreCause(StoreError::Contact(
            ContactError::CorrespondentMalformed
        ))))
    );
    let stored = held(&profile, &alice);
    assert_eq!(stored.identity_doc_bytes(), doc.as_slice());
    assert_eq!(stored.device_list_bytes(), list.as_slice());
    assert_eq!(
        profile
            .database
            .get(&name)
            .unwrap()
            .as_deref()
            .map(Vec::as_slice),
        Some(MALFORMED_CORRESPONDENT.as_slice()),
        "the planted record is not overwritten"
    );
}

#[test]
fn a_contact_a_first_message_already_stored_becomes_a_correspondent_and_keeps_its_pin() {
    let (_disk, profile) = Disk::new();
    let alice = alice();
    let (doc, list) = signed_records(&alice, 2, 3);
    let from_first_message = profile
        .accept_contact_crypto(&alice.account_id(), &doc, &list)
        .unwrap();
    assert!(
        !profile
            .is_correspondent_crypto(&alice.account_id())
            .unwrap()
    );
    let before = contacts::load(&profile.database, &alice.account_id()).unwrap();

    let added = add(&profile, &alice, &doc, &list).unwrap();

    assert!(
        profile
            .is_correspondent_crypto(&alice.account_id())
            .unwrap()
    );
    assert_eq!(
        added.identity_pq_crypto().as_bytes(),
        from_first_message.identity_pq_crypto().as_bytes()
    );
    let after = contacts::load(&profile.database, &alice.account_id()).unwrap();
    assert!(
        after.is_some() && after == before,
        "the records are as they were"
    );
}

#[test]
fn a_newer_list_for_a_held_contact_is_stored_with_its_correspondent() {
    let (_disk, profile) = Disk::new();
    let alice = alice();
    let (doc, list) = signed_records(&alice, 2, 3);
    profile
        .accept_contact_crypto(&alice.account_id(), &doc, &list)
        .unwrap();
    let newer = alice.device_list(4, &alice.first_devices());

    let added = add(&profile, &alice, &doc, &newer).unwrap();

    assert_eq!(added.device_list_crypto().version(), 4);
    assert_eq!(held(&profile, &alice).device_list_crypto().version(), 4);
    assert!(
        profile
            .is_correspondent_crypto(&alice.account_id())
            .unwrap()
    );
}

#[test]
fn a_held_contact_whose_served_records_are_refused_gets_no_correspondent() {
    let (_disk, profile) = Disk::new();
    let alice = alice();
    let (doc, list) = signed_records(&alice, 2, 3);
    profile
        .accept_contact_crypto(&alice.account_id(), &doc, &list)
        .unwrap();
    let lower_doc = alice.identity_doc(1, &[PUBLIC]);
    let before = contacts::load(&profile.database, &alice.account_id()).unwrap();

    let added = add(&profile, &alice, &lower_doc, &list);

    assert_eq!(added.err(), Some(not_newer(1, 2)));
    assert!(
        !profile
            .is_correspondent_crypto(&alice.account_id())
            .unwrap()
    );
    let after = contacts::load(&profile.database, &alice.account_id()).unwrap();
    assert!(
        after.is_some() && after == before,
        "the stored contact is as it was"
    );
}

#[test]
fn a_refused_identity_doc_beside_a_newer_list_stores_the_list_and_no_correspondent() {
    let (_disk, profile) = Disk::new();
    let alice = alice();
    let (doc, list) = signed_records(&alice, 2, 3);
    profile
        .accept_contact_crypto(&alice.account_id(), &doc, &list)
        .unwrap();
    let lower_doc = alice.identity_doc(1, &[PUBLIC]);
    let newer = alice.device_list(4, &alice.first_devices());

    let added = add(&profile, &alice, &lower_doc, &newer);

    assert_eq!(added.err(), Some(not_newer(1, 2)));
    assert_eq!(
        held(&profile, &alice).device_list_crypto().version(),
        4,
        "what the refused answer's list taught is kept (merge list, point 6.1)"
    );
    assert!(
        !profile
            .is_correspondent_crypto(&alice.account_id())
            .unwrap()
    );
}

#[test]
fn a_lost_swap_to_the_same_contact_still_makes_it_a_correspondent() {
    let (disk, profile) = Disk::new();
    let alice = alice();
    let (doc, list) = signed_records(&alice, 1, 1);
    let other = disk.open();
    let (account, stored_doc, stored_list) = (alice.account_id(), doc.clone(), list.clone());
    let folds = Rc::new(Cell::new(0_usize));
    let _hook = set_before_fold_store({
        let folds = Rc::clone(&folds);
        move || {
            folds.set(folds.get() + 1);
            // Another handle stores the same records between the decision and
            // the store: the swap fails, and the second round finds them held.
            other
                .accept_contact_crypto(&account, &stored_doc, &stored_list)
                .unwrap();
        }
    });

    let added = add(&profile, &alice, &doc, &list);

    assert!(added.is_ok(), "{:?}", added.err());
    assert_eq!(
        folds.get(),
        1,
        "the unchanged second round stores nothing new"
    );
    assert!(
        profile
            .is_correspondent_crypto(&alice.account_id())
            .unwrap()
    );
}
