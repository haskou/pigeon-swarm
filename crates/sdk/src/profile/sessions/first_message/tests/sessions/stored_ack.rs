// SPDX-License-Identifier: AGPL-3.0-only
//! A text is acknowledged only when the receiving device stored it (ADR 0021 section 2.6.2,
//! "Seen message ids (receiver)"): when the history refuses the row, the text is handed out once
//! with the reason, its id is not recorded and no acknowledgement is owed, so the sender's second
//! copy is stored and acknowledged once there is room. Real `SQLCipher` files and real libsignal
//! sessions; the only double is the directory connection.

use pigeon_store::{
    error::{HistoryError, StoreError},
    seen_messages::Seen,
};

use super::history::fill_to_the_conversation_bound;
use super::seen_messages::{
    bob_accepted_alice, entry, id, open_in, queue_ack, queued_for, send_id, texts,
};
use super::*;
use crate::profile::{HistoryWriteError, history::fault_hook};
use pigeon_core::history::charge::Scope;

/// Bob, who accepted Alice and holds her grant, opens her text `hello` (id 7) while every history
/// write meets the store error that `fault` makes: what the open handed, and the two parties.
async fn open_while_the_history_refuses(fault: fn() -> StoreError, reason: HistoryWriteError) {
    let (alice, mut bob) = bob_accepted_alice().await;
    let owed_before = bob.profile.owed_acks(None).len();
    let sealed = send_id(&alice, &mut bob, b"hello", id(7)).await;
    let _fault = fault_hook::set(move || Err(fault()));
    let mut inbox = bob
        .profile
        .inbox(clock())
        .reading(&bob.profile.use_for_tests(b"public"));

    let (received, replies) = open_in(&bob, &mut inbox, &sealed).unwrap();

    assert_eq!(received.as_slice(), b"hello", "the text is not lost");
    assert!(
        matches!(&*received, Received::Message(_, _, Some(error)) if *error == reason),
        "{received:?}"
    );
    assert!(replies.ack.is_none(), "no acknowledgement for a lost text");
    assert_eq!(entry(&bob, &alice, &id(7)), None, "the id is not recorded");
    assert_eq!(
        bob.profile.owed_acks(None).len(),
        owed_before,
        "no acknowledgement is owed for it"
    );
    assert_eq!(
        texts(&bob, &alice),
        [b"first".to_vec()],
        "no row for the lost text"
    );
}

#[tokio::test]
async fn a_text_the_history_refuses_for_a_full_profile_is_acknowledged_by_nobody() {
    open_while_the_history_refuses(
        || StoreError::History(HistoryError::HistoryFull(Scope::Profile)),
        HistoryWriteError::ProfileFull,
    )
    .await;
}

#[tokio::test]
async fn a_text_the_history_refuses_for_a_full_conversation_is_acknowledged_by_nobody() {
    open_while_the_history_refuses(
        || StoreError::History(HistoryError::HistoryFull(Scope::Conversation)),
        HistoryWriteError::ConversationFull,
    )
    .await;
}

#[tokio::test]
async fn a_text_the_history_refuses_as_damaged_is_acknowledged_by_nobody() {
    open_while_the_history_refuses(
        || StoreError::History(HistoryError::HistoryDamaged),
        HistoryWriteError::Damaged,
    )
    .await;
}

#[tokio::test]
async fn a_text_the_history_cannot_write_is_acknowledged_by_nobody() {
    open_while_the_history_refuses(
        || StoreError::BackendFault(None),
        HistoryWriteError::Unavailable,
    )
    .await;
}

#[tokio::test]
async fn the_second_copy_of_a_lost_text_is_stored_and_acknowledged_once_there_is_room() {
    let (mut alice, mut bob) = bob_accepted_alice().await;
    fill_to_the_conversation_bound(&bob, &alice);
    let first = send_id(&alice, &mut bob, b"hello", id(7)).await;
    let second = send_id(&alice, &mut bob, b"hello", id(7)).await;
    let mut inbox = bob
        .profile
        .inbox(clock())
        .reading(&bob.profile.use_for_tests(b"public"));
    let (lost, replies) = open_in(&bob, &mut inbox, &first).unwrap();
    assert!(matches!(
        *lost,
        Received::Message(_, _, Some(HistoryWriteError::ConversationFull))
    ));
    assert!(replies.ack.is_none());

    bob.profile
        .delete_history_crypto(&alice.account_id())
        .unwrap();
    let (stored, replies) = open_in(&bob, &mut inbox, &second).unwrap();

    assert!(
        matches!(*stored, Received::Message(_, _, None)),
        "{stored:?}"
    );
    assert_eq!(texts(&bob, &alice), [b"hello".to_vec()], "stored once");
    let owed = entry(&bob, &alice, &id(7));
    assert!(matches!(owed, Some(Seen::Owed(_))), "{owed:?}");
    let due = replies.ack.expect("the stored copy is acknowledged");
    assert!(queue_ack(&bob, &mut alice, due).await.is_some());
    assert_eq!(queued_for(&bob, &alice), 1);
}

#[tokio::test]
async fn the_second_copy_of_a_lost_text_while_the_history_stays_full_is_shown_again_and_not_acknowledged()
 {
    let (alice, mut bob) = bob_accepted_alice().await;
    fill_to_the_conversation_bound(&bob, &alice);
    let first = send_id(&alice, &mut bob, b"hello", id(7)).await;
    let second = send_id(&alice, &mut bob, b"hello", id(7)).await;
    let mut inbox = bob
        .profile
        .inbox(clock())
        .reading(&bob.profile.use_for_tests(b"public"));
    let rows = texts(&bob, &alice).len();

    for blob in [&first, &second] {
        let (shown, replies) = open_in(&bob, &mut inbox, blob).unwrap();

        assert_eq!(shown.as_slice(), b"hello", "shown for each copy");
        assert!(matches!(
            *shown,
            Received::Message(_, _, Some(HistoryWriteError::ConversationFull))
        ));
        assert!(replies.ack.is_none(), "the sender is never told it arrived");
        assert_eq!(entry(&bob, &alice, &id(7)), None);
    }
    assert_eq!(texts(&bob, &alice).len(), rows, "nothing was stored");
}

#[tokio::test]
async fn a_crash_between_the_ratchet_step_and_the_history_row_acknowledges_nothing_and_the_second_copy_recovers_the_text()
 {
    let (mut alice, mut bob) = bob_accepted_alice().await;
    let owed_before = bob.profile.owed_acks(None).len();
    let first = send_id(&alice, &mut bob, b"hello", id(7)).await;
    let second = send_id(&alice, &mut bob, b"hello", id(7)).await;
    // The process ends after the commit of the ratchet step and before the history transaction.
    let crash = fault_hook::before_write(|| panic!("the process ends here"));
    let mut inbox = bob
        .profile
        .inbox(clock())
        .reading(&bob.profile.use_for_tests(b"public"));
    let ended = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        drop(open_in(&bob, &mut inbox, &first));
    }));
    drop(crash);
    drop(inbox);
    assert!(ended.is_err(), "the hook ended the open");

    bob.restart();

    assert!(open(&bob, &first).is_err(), "the ratchet step was stored");
    assert_eq!(entry(&bob, &alice, &id(7)), None, "no id was recorded");
    assert_eq!(
        bob.profile.owed_acks(None).len(),
        owed_before,
        "nothing is owed"
    );
    assert_eq!(queued_for(&bob, &alice), 0, "no acknowledgement is queued");
    assert_eq!(texts(&bob, &alice), [b"first".to_vec()], "no row");

    // The next run fetches the list of Alice again, as its first send does.
    send(&bob, &mut alice, b"back again").await.unwrap();
    let mut inbox = bob
        .profile
        .inbox(clock())
        .reading(&bob.profile.use_for_tests(b"public"));
    let (recovered, replies) = open_in(&bob, &mut inbox, &second).unwrap();

    assert!(matches!(*recovered, Received::Message(_, _, None)));
    assert_eq!(
        texts(&bob, &alice),
        [b"hello".to_vec(), b"first".to_vec()],
        "the second copy stored the text"
    );
    let due = replies.ack.expect("the stored text is acknowledged");
    assert!(queue_ack(&bob, &mut alice, due).await.is_some());
}

#[tokio::test]
async fn a_text_of_a_sender_no_list_confirmed_in_this_open_has_no_row_no_id_and_no_acknowledgement()
{
    let (mut alice, mut bob) = bob_accepted_alice().await;
    // The next run has fetched no list of Alice yet.
    bob.restart();
    let owed_before = bob.profile.owed_acks(None).len();
    let sealed = send_id(&alice, &mut bob, b"hello", id(7)).await;
    let again = send_id(&alice, &mut bob, b"hello", id(7)).await;
    let mut inbox = bob
        .profile
        .inbox(clock())
        .reading(&bob.profile.use_for_tests(b"public"));

    let (received, replies) = open_in(&bob, &mut inbox, &sealed).unwrap();

    assert!(
        matches!(*received, Received::Unconfirmed(_)),
        "{received:?}"
    );
    assert_eq!(received.as_slice(), b"hello", "handed out once");
    assert_eq!(texts(&bob, &alice), [b"first".to_vec()], "no history row");
    assert!(replies.ack.is_none(), "nobody is told that it arrived");
    assert_eq!(entry(&bob, &alice, &id(7)), None, "no id is recorded");
    assert_eq!(bob.profile.owed_acks(None).len(), owed_before);
    // Control: the second copy of the same text, once a send of this open fetched the list.
    send(&bob, &mut alice, b"to Alice").await.unwrap();
    let mut inbox = bob
        .profile
        .inbox(clock())
        .reading(&bob.profile.use_for_tests(b"public"));
    let (stored, replies) = open_in(&bob, &mut inbox, &again).unwrap();
    assert!(matches!(*stored, Received::Message(_, _, None)));
    assert_eq!(texts(&bob, &alice).len(), 2, "its row");
    assert!(replies.ack.is_some());
    assert!(matches!(entry(&bob, &alice, &id(7)), Some(Seen::Owed(_))));
}
