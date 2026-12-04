// SPDX-License-Identifier: AGPL-3.0-only
//! What the first send of an open records as fetched, and what it does not
//! (ADR 0002 section 2.10; `device_send/first_send.rs`). The set `ListsFetched`
//! takes an address only from the proof of a verified answer, and the proof is
//! made only after the answer was accepted and the holder of the id pinned; each
//! case here reads the set itself (`ListsFetched::confirm`), so a record made
//! before the acceptance, or for the wrong key, fails the case even when the
//! send that follows would fetch again for another reason. Real profiles, real
//! records; the only double is the directory connection.

use super::super::revoked_support::id_reuse_list;
use super::*;

#[tokio::test]
async fn a_list_that_hands_the_id_to_another_key_is_refused_and_records_no_device() {
    let (alice, mut bob) = restored_before_a_revocation().await;
    let (id_handed_over, _newcomer) = id_reuse_list(&bob, FIRST_VERSION + 1);
    serve_list(&mut bob, id_handed_over).await;
    let before = Counts::of(&bob.served);

    let refused = send(&alice, &mut bob, b"to the old holder").await;

    assert!(is_device_not_active(&refused), "{refused:?}");
    before.assert_only_lists_since(&bob.served, 1);
    let stored = alice
        .profile
        .contact_crypto(&bob.account_id())
        .unwrap()
        .unwrap();
    let new_holder = stored
        .device_list_crypto()
        .active_device(bob.account.device_id())
        .unwrap();
    assert!(
        new_holder != bob.remote(),
        "control: the stored list hands the id to another key"
    );
    assert!(
        alice.profile.lists_fetched.confirm(&new_holder).is_none(),
        "the new holder of the id was not recorded"
    );
    assert!(
        alice.profile.lists_fetched.confirm(&bob.remote()).is_none(),
        "the pinned holder was not recorded"
    );
}

#[tokio::test]
async fn a_fork_that_teaches_a_revocation_ends_the_send_and_records_no_device() {
    let mut alice = party("alice", 3).await;
    let mut bob = party("bob", 3).await;
    send(&alice, &mut bob, b"first").await.unwrap();
    // The same version as the held list, with another content: a fork.
    let mut forked = alices_devices(&bob);
    forked.revoke(&key_of(&bob)).unwrap();
    let fork = alices_list(&bob, FIRST_VERSION, &forked);
    serve_list(&mut bob, fork).await;
    alice.restart();
    let before = Counts::of(&bob.served);

    let refused = send(&alice, &mut bob, b"after the fork").await;

    assert!(
        matches!(refused, Err(SdkError::PeerEquivocation { .. })),
        "{:?}",
        refused.as_ref().err()
    );
    before.assert_only_lists_since(&bob.served, 1);
    assert!(
        alice.profile.lists_fetched.confirm(&bob.remote()).is_none(),
        "a fork records nothing"
    );
}

#[tokio::test]
async fn a_list_that_verifies_records_the_device_it_shows_active() {
    let (mut alice, mut bob) = (party("alice", 3).await, party("bob", 3).await);
    send(&alice, &mut bob, b"first").await.unwrap();
    alice.restart();
    assert!(
        alice.profile.lists_fetched.confirm(&bob.remote()).is_none(),
        "control: a new open records nothing"
    );

    send(&alice, &mut bob, b"first of the open").await.unwrap();

    assert!(
        alice.profile.lists_fetched.confirm(&bob.remote()).is_some(),
        "the verified list recorded the active holder"
    );
}

#[tokio::test]
async fn a_resolution_of_a_device_with_no_row_records_the_device() {
    let (alice, mut bob) = (party("alice", 3).await, party("bob", 3).await);
    assert!(alice.row_for(&bob).is_none(), "control: no row yet");

    send(&alice, &mut bob, b"first ever").await.unwrap();

    assert!(
        alice.profile.lists_fetched.confirm(&bob.remote()).is_some(),
        "the resolution fetched and verified the list"
    );
    let before = Counts::of(&bob.served);
    send(&alice, &mut bob, b"second").await.unwrap();
    before.assert_only_lists_since(&bob.served, 0);
}
