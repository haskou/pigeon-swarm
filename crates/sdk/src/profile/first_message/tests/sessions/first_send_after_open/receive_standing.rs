// SPDX-License-Identifier: AGPL-3.0-only
//! Who a received message is from after a profile opens (ADR 0002 section 2.10,
//! R7 receive side; user decision of 2026-11-14, bound pick SL-PICK-PS947 option
//! (b), per open; `device_send/first_send.rs`, "The receive side"). Real
//! profiles (`SQLCipher` files, Argon2id), real libsignal sessions, real signed
//! records; the only double is the directory connection.
//!
//! A message names its sender only when a `DeviceList` a node served in this
//! open recorded the device; every other message is returned with its text and
//! no sender. The pins: a restored copy shows no message of a revoked device as
//! the contact's (one message, many messages over two opens, both paths); an
//! honest contact is unconfirmed until a fetch; a fetch that revokes confirms
//! nothing; a confirmation lasts one open; the list a first message carries
//! never confirms; a poisoned set confirms nothing; and the residual that stays,
//! a node that withholds the revoking list (ADR 0014 section 2.9, row 1).

use super::{super::grants::may_grant, *};
use crate::linking::InboxOutcome;

/// What a restored copy faces: Alice and Bob exchanged a first message and a
/// reply, Alice copied her profile, learned that Bob's key is revoked, and put
/// the copy back. Bob's profile plays the thief who holds the revoked device
/// (its keys and its session): the `thief_messages` it sealed after the
/// revocation are returned, not opened. Bob's node still serves the list
/// without the revocation; the revoking list is returned for the test to serve.
async fn restored_with_a_thief(thief_messages: usize) -> (Party, Party, Vec<Vec<u8>>, Vec<u8>) {
    let (mut alice, mut bob) = (party("alice", 3).await, party("bob", 3).await);
    let first = send(&alice, &mut bob, b"first").await.unwrap();
    open(&bob, &first).unwrap();
    let reply = send(&bob, &mut alice, b"reply").await.unwrap();
    open(&alice, &reply).unwrap();
    let copy = alice.copy_files();
    let revoking = revoking_list(&bob, FIRST_VERSION + 1);
    learn(&alice, &bob, &revoking).unwrap();
    let mut from_the_thief = Vec::new();
    for _ in 0..thief_messages {
        from_the_thief.push(
            send(&bob, &mut alice, b"from the revoked device")
                .await
                .unwrap(),
        );
    }
    assert!(
        open(&alice, &from_the_thief[0]).is_err(),
        "control: a profile that learned the revocation refuses the message"
    );
    (alice.put_back(&copy), bob, from_the_thief, revoking)
}

/// Whether `received` is a message with `text` and no sender.
fn is_unconfirmed_with(received: &Received, text: &[u8]) -> bool {
    matches!(received, Received::Unconfirmed(shown) if shown.as_slice() == text)
}

/// `party` opens `blob` through the one public entry of its inbox.
async fn open_or_link(party: &Party, blob: &[u8]) -> InboxOutcome {
    let handle = party.profile.device_account().unwrap();
    party
        .profile
        .inbox(clock())
        .open_or_link(&handle, blob)
        .await
        .unwrap()
}

/// Alice sent to Bob and Bob opened it, so both hold a session and Alice's
/// open recorded Bob's device.
async fn alice_wrote_to_bob() -> (Party, Party) {
    let alice = party("alice", 3).await;
    let mut bob = party("bob", 3).await;
    let first = send(&alice, &mut bob, b"first").await.unwrap();
    open(&bob, &first).unwrap();
    (alice, bob)
}

// A restored copy and a revoked device (C8, C12, C13).

#[tokio::test]
async fn a_restored_profile_shows_no_message_of_a_revoked_key_as_the_contact_and_refuses_it_after_a_list_fetch()
 {
    let (alice, mut bob, from_the_thief, revoking) = restored_with_a_thief(2).await;

    let shown = open(&alice, &from_the_thief[0]).unwrap();

    assert!(
        is_unconfirmed_with(&shown, b"from the revoked device"),
        "the restored profile shows the text with no sender, never as Bob's: {shown:?}"
    );
    serve_list(&mut bob, revoking).await;
    let first_send = send(&alice, &mut bob, b"to Bob").await;
    assert!(is_device_not_active(&first_send), "{first_send:?}");
    assert!(
        open(&alice, &from_the_thief[1]).is_err(),
        "the fetch taught the revocation: the next message is refused"
    );
}

#[tokio::test]
async fn a_restored_profile_shows_none_of_many_messages_of_a_revoked_device_as_the_contact() {
    let (mut alice, bob, established, _revoking) = restored_with_a_thief(5).await;
    // The thief also starts a new session: its row is gone, so its next send
    // starts from Alice's bundle and carries the old list as attached records.
    bob.plant_row_for(&alice, b"");
    let session_starting = send(&bob, &mut alice, b"a new session from the revoked device")
        .await
        .unwrap();
    assert!(starts_session(&session_starting));
    let mut shown = Vec::new();

    for blob in &established[..3] {
        shown.push(open(&alice, blob).unwrap());
    }
    alice.restart();
    for blob in &established[3..] {
        shown.push(open(&alice, blob).unwrap());
    }
    shown.push(open(&alice, &session_starting).unwrap());

    assert_eq!(shown.len(), 6);
    let as_the_contact = shown
        .iter()
        .filter(|received| received.confirmed_sender().is_some())
        .count();
    assert_eq!(as_the_contact, 0, "no message is shown as Bob's: {shown:?}");
    assert!(
        shown[..5]
            .iter()
            .all(|received| is_unconfirmed_with(received, b"from the revoked device")),
        "{shown:?}"
    );
    assert!(is_unconfirmed_with(
        &shown[5],
        b"a new session from the revoked device"
    ));
}

#[tokio::test]
async fn a_fetch_that_revokes_the_device_confirms_none_of_its_messages() {
    let (alice, mut bob, from_the_thief, revoking) = restored_with_a_thief(1).await;
    serve_list(&mut bob, revoking).await;

    let refused = send(&alice, &mut bob, b"to Bob").await;

    assert!(is_device_not_active(&refused), "{refused:?}");
    assert!(open(&alice, &from_the_thief[0]).is_err());
    assert!(
        alice.profile.lists_fetched.confirm(&bob.remote()).is_none(),
        "the fetch that revoked the device did not record it"
    );
}

// An honest contact (C11, C14, C15, C16).

#[tokio::test]
async fn a_message_from_a_device_no_fetch_of_this_open_confirmed_is_returned_with_no_sender() {
    let (mut alice, mut bob) = alice_wrote_to_bob().await;
    alice.restart();
    let after_the_restart = send(&bob, &mut alice, b"after the restart").await.unwrap();
    let unconfirmed = open(&alice, &after_the_restart).unwrap();
    let before = Counts::of(&bob.served);

    send(&alice, &mut bob, b"to Bob").await.unwrap();
    let after_the_fetch = send(&bob, &mut alice, b"after the fetch").await.unwrap();
    let confirmed = open(&alice, &after_the_fetch).unwrap();

    assert!(
        is_unconfirmed_with(&unconfirmed, b"after the restart"),
        "{unconfirmed:?}"
    );
    before.assert_only_lists_since(&bob.served, 1);
    assert_eq!(confirmed.as_slice(), b"after the fetch");
    assert_eq!(confirmed.confirmed_sender(), Some(&bob.remote()));
}

#[tokio::test]
async fn a_confirmation_lasts_one_open() {
    let (mut alice, bob) = alice_wrote_to_bob().await;
    let in_the_first_open = send(&bob, &mut alice, b"in the first open").await.unwrap();
    let in_the_second_open = send(&bob, &mut alice, b"in the second open").await.unwrap();

    let first = open_or_link(&alice, &in_the_first_open).await;
    alice.restart();
    let second = open_or_link(&alice, &in_the_second_open).await;

    assert!(
        matches!(&first, InboxOutcome::Message(text, _) if text.as_slice() == b"in the first open"),
        "the open that sent to Bob confirmed him"
    );
    assert!(
        matches!(&second, InboxOutcome::UnconfirmedMessage(text) if text.as_slice() == b"in the second open"),
        "the next open has not fetched Bob's list"
    );
}

#[tokio::test]
async fn a_first_message_is_confirmed_only_by_a_served_list_never_by_its_attached_list() {
    let (mut alice, mut bob) = (party("alice", 3).await, party("bob", 3).await);
    may_grant(&alice, &bob);
    let first = send(&bob, &mut alice, b"hello alice").await.unwrap();
    assert!(starts_session(&first));

    let attached_only = open(&alice, &first).unwrap();
    let (handle, peer) = (alice.profile.device_account().unwrap(), bob.account_id());
    let sealed = alice
        .profile
        .accept_correspondent(
            &handle,
            &mut bob.served,
            &peer,
            &public(),
            SizeClass::MailboxPut,
            clock(),
        )
        .await
        .unwrap();
    let grant_only = sealed[0].1.as_ref().unwrap();
    open(&bob, grant_only).unwrap();
    let after_the_fetch = send(&bob, &mut alice, b"after the fetch").await.unwrap();
    let confirmed = open(&alice, &after_the_fetch).unwrap();

    assert!(
        is_unconfirmed_with(&attached_only, b"hello alice"),
        "the list the first message carried confirms nothing: {attached_only:?}"
    );
    assert_eq!(confirmed.as_slice(), b"after the fetch");
    assert_eq!(confirmed.confirmed_sender(), Some(&bob.remote()));
}

#[tokio::test]
async fn a_poisoned_fetch_set_confirms_no_sender() {
    let (mut alice, mut bob) = alice_wrote_to_bob().await;
    let before_the_poison = send(&bob, &mut alice, b"before the poison").await.unwrap();
    assert!(
        open(&alice, &before_the_poison)
            .unwrap()
            .confirmed_sender()
            .is_some(),
        "control: the open that sent to Bob confirms him"
    );
    alice.profile.lists_fetched.poison_for_a_test();
    let after_the_poison = send(&bob, &mut alice, b"after the poison").await.unwrap();
    let before = Counts::of(&bob.served);

    let shown = open(&alice, &after_the_poison).unwrap();
    send(&alice, &mut bob, b"one").await.unwrap();
    send(&alice, &mut bob, b"two").await.unwrap();

    assert!(
        is_unconfirmed_with(&shown, b"after the poison"),
        "a poisoned set confirms nobody: {shown:?}"
    );
    before.assert_only_lists_since(&bob.served, 2);
}

// The residual that stays (ADR 0014 section 2.9, row 1; C17).

#[tokio::test]
async fn a_node_that_withholds_the_revoking_list_confirms_the_revoked_device_after_a_restore() {
    let (mut alice, mut bob, from_the_thief, revoking) = restored_with_a_thief(2).await;

    let through_the_stale_node = send(&alice, &mut bob, b"to Bob").await;
    let shown = open(&alice, &from_the_thief[0]).unwrap();

    assert!(
        through_the_stale_node.is_ok(),
        "the node served the list without the revocation: {through_the_stale_node:?}"
    );
    assert_eq!(
        shown.confirmed_sender(),
        Some(&bob.remote()),
        "the residual: the stale list confirmed the revoked device"
    );
    serve_list(&mut bob, revoking).await;
    alice.restart();
    let after_the_reopen = send(&alice, &mut bob, b"to Bob again").await;
    assert!(
        is_device_not_active(&after_the_reopen),
        "{after_the_reopen:?}"
    );
    assert!(
        open(&alice, &from_the_thief[1]).is_err(),
        "the node serves the revocation: the next message is refused"
    );
}
