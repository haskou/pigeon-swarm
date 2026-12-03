// SPDX-License-Identifier: AGPL-3.0-only
//! A message from a device its contact holds as revoked or standby is refused
//! (ADR 0011 section 2.6, "Decrypt-then-bind" and R4): not shown, no one-time prekey spent, nothing stored.
//! The deletion of the rows of a revoked key is not what these tests rely on:
//! the row is planted back under the key, so that only the holder check can
//! refuse. Real profiles, real sessions, real signed lists.

use super::{
    confirmation::{alices_devices, alices_list},
    revoked_support::*,
    *,
};
use crate::error::CoreCause;

/// Bob holds a confirmed session with Alice and Alice sent him a message on it
/// (a ratchet message, not a session-starting one).
async fn bob_holding_an_established_message_of_alice() -> (Party, Party, Vec<u8>) {
    let (mut alice, mut bob) = bob_bound_alices_first_message().await;
    let reply = send(&bob, &mut alice, b"a reply").await.unwrap();
    open(&alice, &reply).unwrap();
    let established = send(&alice, &mut bob, b"an established message")
        .await
        .unwrap();
    assert!(!starts_session(&established));
    (alice, bob, established)
}

#[tokio::test]
async fn a_message_from_a_revoked_device_is_refused_and_not_shown() {
    let (alice, bob, established) = bob_holding_an_established_message_of_alice().await;
    let (name, row) = (row_name_of(&alice), bob.row_for(&alice).unwrap());
    learn(&bob, &alice, &revoking_list(&alice, FIRST_VERSION + 1)).unwrap();
    // A row under the revoked key that the deletion did not see (a restored
    // file): the holder check is what refuses.
    plant(&bob, &name, &row);
    let before = snapshot(&bob);

    let refused = open(&bob, &established);

    assert!(
        matches!(refused, Err(ReceiveError::NoActiveHolder)),
        "{refused:?}"
    );
    assert!(snapshot(&bob) == before, "nothing was stored");
}

#[tokio::test]
async fn a_message_from_a_standby_device_is_refused_and_not_shown() {
    let (alice, bob, established) = bob_holding_an_established_message_of_alice().await;
    learn(&bob, &alice, &standby_list(&alice, FIRST_VERSION + 1)).unwrap();
    assert!(bob.row_for(&alice).is_some(), "a standby key keeps its row");
    let before = snapshot(&bob);

    let refused = open(&bob, &established);

    assert!(
        matches!(
            refused,
            Err(ReceiveError::Core(CoreCause(CoreError::NoSession)))
        ),
        "a standby key has no session of its own: {refused:?}"
    );
    assert!(snapshot(&bob) == before, "nothing was stored");
}

#[tokio::test]
async fn a_prekey_message_that_names_a_revoked_device_opens_no_session() {
    let alice = party("alice", 3).await;
    let mut bob = party("bob", 3).await;
    let first = send(&alice, &mut bob, b"first").await.unwrap();
    // Bob learns the revocation before he opens the message (first sight of
    // Alice, from a list that already revokes her key).
    learn(&bob, &alice, &revoking_list(&alice, FIRST_VERSION + 1)).unwrap();
    let before = snapshot(&bob);

    let refused = open(&bob, &first);

    assert!(
        matches!(refused, Err(ReceiveError::NoActiveHolder)),
        "{refused:?}"
    );
    assert_eq!(bob.session_row_count(), 0, "no session was opened");
    assert!(
        snapshot(&bob) == before,
        "no one-time prekey spent, contact unchanged"
    );
}

#[tokio::test]
async fn a_prekey_message_that_names_a_standby_device_opens_no_session() {
    let alice = party("alice", 3).await;
    let mut bob = party("bob", 3).await;
    let first = send(&alice, &mut bob, b"first").await.unwrap();
    learn(&bob, &alice, &standby_list(&alice, FIRST_VERSION + 1)).unwrap();
    let before = snapshot(&bob);

    let refused = open(&bob, &first);

    assert!(
        matches!(
            refused,
            Err(ReceiveError::Core(CoreCause(CoreError::Binding(
                BindingError::Invalid
            ))))
        ),
        "{refused:?}"
    );
    assert_eq!(bob.session_row_count(), 0, "no session was opened");
    assert!(
        snapshot(&bob) == before,
        "no prekey spent, contact unchanged"
    );
}

/// Bob holds version 3 of Alice's list, which still lists her key, and learns
/// from the older version 2 that it is revoked: the revocation lives only in the
/// stored set of revoked keys, not in the newest signed list.
fn learn_a_revocation_only_in_the_stored_set(bob: &Party, alice: &Party) {
    let newer = alices_list(alice, FIRST_VERSION + 2, &alices_devices(alice));
    learn(bob, alice, &newer).unwrap();
    learn(bob, alice, &revoking_list(alice, FIRST_VERSION + 1)).unwrap();
}

#[tokio::test]
async fn a_message_from_a_device_revoked_only_in_the_stored_set_is_refused_and_not_shown() {
    let (alice, bob, established) = bob_holding_an_established_message_of_alice().await;
    let (name, row) = (row_name_of(&alice), bob.row_for(&alice).unwrap());
    learn_a_revocation_only_in_the_stored_set(&bob, &alice);
    plant(&bob, &name, &row);
    let before = snapshot(&bob);

    let refused = open(&bob, &established);

    assert!(
        matches!(refused, Err(ReceiveError::NoActiveHolder)),
        "{refused:?}"
    );
    assert!(snapshot(&bob) == before, "nothing was stored");
}

#[tokio::test]
async fn a_prekey_message_of_a_device_revoked_only_in_the_stored_set_opens_no_session() {
    let alice = party("alice", 3).await;
    let mut bob = party("bob", 3).await;
    let first = send(&alice, &mut bob, b"first").await.unwrap();
    learn_a_revocation_only_in_the_stored_set(&bob, &alice);
    let before = snapshot(&bob);

    let refused = open(&bob, &first);

    assert!(
        matches!(refused, Err(ReceiveError::NoActiveHolder)),
        "{refused:?}"
    );
    assert_eq!(bob.session_row_count(), 0, "no session was opened");
    assert!(
        snapshot(&bob) == before,
        "no prekey spent, contact unchanged"
    );
}
