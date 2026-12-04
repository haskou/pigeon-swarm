// SPDX-License-Identifier: AGPL-3.0-only
//! The deletion of the session rows of a newly revoked key (ADR 0011 section
//! 2.6 point 6.5), in the transaction that stores the list that taught the
//! revocation. Real profiles
//! and signed lists; a row is planted where a test needs one the deletion
//! already removed.

use pigeon_store::error::{ContactError, SessionError, StoreError};

use super::{
    confirmation::{alices_devices, alices_list, held_list_bytes},
    revoked_support::*,
    send_conflict::OtherHandle,
    *,
};
use crate::contacts::{KnownTrust, Source, accept_from};
use crate::error::StoreCause;

#[tokio::test]
async fn learning_a_revocation_deletes_the_bound_session_of_the_revoked_device() {
    let (alice, bob) = bob_bound_alices_first_message().await;
    assert_eq!(bob.row_for(&alice).unwrap()[0], BOUND_NOT_CONFIRMED);

    learn(&bob, &alice, &revoking_list(&alice, FIRST_VERSION + 1)).unwrap();

    assert!(bob.row_for(&alice).is_none(), "the 0x01 row is gone");
    assert_eq!(bob.session_row_count(), 0);
}

#[tokio::test]
async fn learning_a_revocation_deletes_the_send_ready_session_of_the_revoked_device() {
    let alice = party("alice", 3).await;
    let mut bob = party("bob", 3).await;
    send(&alice, &mut bob, b"hello").await.unwrap();
    assert_eq!(alice.row_for(&bob).unwrap()[0], SEND_READY);

    learn(&alice, &bob, &revoking_list(&bob, FIRST_VERSION + 1)).unwrap();

    assert!(alice.row_for(&bob).is_none(), "the 0x02 row is gone");
    assert_eq!(alice.session_row_count(), 0);
}

#[tokio::test]
async fn the_row_of_a_standby_key_is_deleted_when_the_key_is_revoked_and_not_before() {
    let (alice, bob) = bob_bound_alices_first_message().await;
    // A newer device takes her id: her key is a standby key, not revoked.
    learn(&bob, &alice, &standby_list(&alice, FIRST_VERSION + 1)).unwrap();
    assert!(
        bob.row_for(&alice).is_some(),
        "a standby key is not revoked"
    );

    learn(&bob, &alice, &revoking_list(&alice, FIRST_VERSION + 2)).unwrap();

    assert!(bob.row_for(&alice).is_none(), "the row is gone");
}

#[tokio::test]
async fn a_revocation_taught_by_an_older_list_deletes_the_row_too() {
    let (alice, bob) = bob_bound_alices_first_message().await;
    // Bob holds version 3 that still lists the key; the node serves the older
    // version 2, which revokes it: the contact learns it from the stale list.
    let newer = alices_list(&alice, FIRST_VERSION + 2, &alices_devices(&alice));
    learn(&bob, &alice, &newer).unwrap();
    assert!(bob.row_for(&alice).is_some());

    learn(&bob, &alice, &revoking_list(&alice, FIRST_VERSION + 1)).unwrap();

    assert!(bob.row_for(&alice).is_none(), "the row is gone");
}

#[tokio::test]
async fn a_key_with_rows_under_two_device_ids_loses_both() {
    let (alice, bob) = bob_bound_alices_first_message().await;
    let row = bob.row_for(&alice).unwrap();
    let (account, key) = (alice.account_id(), key_of(&alice));
    // The join of two lists keeps the lowest id per key, so one key can hold a
    // row under another id too (ids 12 and 127 also pin that the row of id 1 is
    // a text prefix of theirs).
    let other_ids = [12_u8, 127];
    for id in other_ids {
        plant(&bob, &row_name_under(&account, &key, id), &row);
    }
    assert_eq!(rows_of_key(&bob, &account, &key).len(), 3);

    learn(&bob, &alice, &revoking_list(&alice, FIRST_VERSION + 1)).unwrap();

    assert_eq!(rows_of_key(&bob, &account, &key), Vec::<String>::new());
}

#[tokio::test]
async fn a_revocation_leaves_every_other_row_and_record_in_place() {
    let (alice, bob) = bob_bound_alices_first_message().await;
    let row = bob.row_for(&alice).unwrap();
    let (account, key) = (alice.account_id(), key_of(&alice));
    let other_key = key_of(&bob);
    let neighbours = [
        // Another key of the same account, and the same key of another account.
        row_name_under(&account, &other_key, 1),
        row_name_under(&bob.account_id(), &key, 1),
        // The names that touch the range of the key: the bound that ends it
        // (the byte after the separator) and the name just before it.
        range_end_name(&account, &key),
        name_before_range(&account, &key),
    ];
    for name in &neighbours {
        plant(&bob, name, &row);
    }
    let before = all_names(&bob);

    learn(&bob, &alice, &revoking_list(&alice, FIRST_VERSION + 1)).unwrap();

    let after = all_names(&bob);
    let removed: Vec<_> = before.iter().filter(|name| !after.contains(name)).collect();
    assert_eq!(
        removed,
        [&row_name_of(&alice)],
        "only the row of the key goes"
    );
    for name in &neighbours {
        assert!(
            value_at(&bob, name).as_deref() == Some(row.as_slice()),
            "{name}"
        );
    }
}

#[tokio::test]
async fn a_failed_write_beside_the_list_keeps_the_old_contact_and_the_row() {
    let (alice, bob) = bob_bound_alices_first_message().await;
    let read = bob.profile.read_contact(&alice.account_id()).unwrap();
    let held = read.as_ref().map(|read| &read.contact);
    let acceptance = accept_from(
        Source::Served,
        held,
        KnownTrust::default(),
        &alice.account_id(),
        &alice.identity_doc,
        &revoking_list(&alice, FIRST_VERSION + 1),
    )
    .result
    .unwrap();
    let list_before = held_list_bytes(&bob, &alice);
    let row_before = bob.row_for(&alice);

    let refused = bob.profile.store_contact_with(
        &alice.account_id(),
        read.as_ref(),
        &acceptance.contact,
        |_| Err(StoreError::Session(SessionError::SessionRecordNotWritten)),
    );

    assert!(refused.is_err());
    assert_eq!(
        held_list_bytes(&bob, &alice),
        list_before,
        "contact rolled back"
    );
    assert!(bob.row_for(&alice) == row_before, "deletion rolled back");
}

#[tokio::test]
async fn a_lost_swap_of_the_contact_keeps_the_row_of_the_key() {
    let (alice, bob) = bob_bound_alices_first_message().await;
    let read = bob.profile.read_contact(&alice.account_id()).unwrap();
    let held = read.as_ref().map(|read| &read.contact);
    let acceptance = accept_from(
        Source::Served,
        held,
        KnownTrust::default(),
        &alice.account_id(),
        &alice.identity_doc,
        &revoking_list(&alice, FIRST_VERSION + 2),
    )
    .result
    .unwrap();
    // Another handle stores a newer list that revokes nothing, after the read.
    let other = OtherHandle::of(&bob, &alice);
    other
        .profile
        .accept_contact_crypto(
            &alice.account_id(),
            &alice.identity_doc,
            &alices_list(&alice, FIRST_VERSION + 1, &alices_devices(&alice)),
        )
        .unwrap();
    let row_before = bob.row_for(&alice);

    let refused = bob.profile.store_contact_with(
        &alice.account_id(),
        read.as_ref(),
        &acceptance.contact,
        |_| Ok(()),
    );

    assert!(matches!(
        refused,
        Err(SdkError::Store(StoreCause(StoreError::Contact(
            ContactError::ContactChanged
        ))))
    ));
    assert!(bob.row_for(&alice) == row_before, "nothing was deleted");
}

#[tokio::test]
async fn replaying_the_revoking_list_deletes_nothing_the_key_gained_since() {
    let (alice, bob) = bob_bound_alices_first_message().await;
    let (account, key) = (alice.account_id(), key_of(&alice));
    let (name, row) = (row_name_of(&alice), bob.row_for(&alice).unwrap());
    let list = revoking_list(&alice, FIRST_VERSION + 1);
    learn(&bob, &alice, &list).unwrap();
    assert_eq!(rows_of_key(&bob, &account, &key), Vec::<String>::new());
    // A row under the already revoked key appears again (an older build, a
    // restored file); the same list is served once more.
    plant(&bob, &name, &row);

    learn(&bob, &alice, &list).unwrap();

    assert!(
        value_at(&bob, &name).as_deref() == Some(row.as_slice()),
        "the diff of the sets is empty: nothing is new, nothing is deleted"
    );
}

#[tokio::test]
async fn the_row_of_a_new_holder_of_a_reused_id_stays_when_the_old_holder_is_revoked() {
    let (alice, bob) = bob_bound_alices_first_message().await;
    let row = bob.row_for(&alice).unwrap();
    let (list, newcomer) = id_reuse_list(&alice, FIRST_VERSION + 1);
    let holder_row = row_name_under(
        &alice.account_id(),
        &newcomer,
        alice.account.device_id().get(),
    );
    plant(&bob, &holder_row, &row);

    learn(&bob, &alice, &list).unwrap();

    assert!(
        bob.row_for(&alice).is_none(),
        "the revoked key's row is gone"
    );
    assert!(
        value_at(&bob, &holder_row).as_deref() == Some(row.as_slice()),
        "the new holder of the id is another address"
    );
}

#[tokio::test]
async fn a_floor_that_omits_the_key_deletes_its_bound_session_as_a_tombstone_does() {
    let (alice, bob) = bob_bound_alices_first_message().await;
    assert_eq!(bob.row_for(&alice).unwrap()[0], BOUND_NOT_CONFIRMED);
    let key = key_of(&alice);
    let held = bob
        .profile
        .contact_crypto(&alice.account_id())
        .unwrap()
        .unwrap();
    let added_at = held.device_list_crypto().devices().added_at(&key).unwrap();
    // A newer list whose floor is above the key's `added_at` and that omits
    // it: the floor revokes it and leaves no tombstone (spec 3.10.4 point 7.2).
    let version = held.device_list_crypto().version() + 1;
    let newcomer = pigeon_crypto::mothers::device_auth_public_key();
    let other_id = alice.account.device_id().get() % 100 + 1;
    let list = test_signing::checkpoint_list(
        &alice.account.identity().unwrap(),
        &alice.account.identity_pq().unwrap(),
        version,
        added_at + 1,
        1,
        &[test_signing::live(other_id, newcomer, version)],
    );

    let contact = learn(&bob, &alice, &list).unwrap();

    assert_eq!(
        contact.device_list_crypto().version(),
        version,
        "the newer list"
    );
    assert_eq!(
        contact.device_list_crypto().devices().status(&key),
        None,
        "no tombstone"
    );
    assert!(bob.row_for(&alice).is_none(), "the 0x01 row is gone");
    assert_eq!(bob.session_row_count(), 0);
}
