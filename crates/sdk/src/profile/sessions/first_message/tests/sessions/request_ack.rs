// SPDX-License-Identifier: AGPL-3.0-only
//! The acknowledgement of a message request at its acceptance (ADR 0021 section 2.6.2, "Owed
//! acknowledgements"): every text that passes the receive checks is first stored owed, its sender
//! accepted or not; the settle sends one acknowledgement per id, by `Put`, only once the sender
//! is an accepted correspondent, a grant of its device is held and the queue has room; and it
//! settles the entry the moment the acknowledgement is queued. Real `SQLCipher` files, real
//! libsignal sessions; the only double is the directory connection.

use pigeon_core::payload::BlobSource;
use pigeon_crypto::{account::AccountId, work_count};
use pigeon_store::seen_messages::{Seen, owed_row_name, watermark_row_name};

use super::delivery_ack::fill_the_acknowledgement_share;
use super::grants::with_mailbox;
use super::seen_messages::{
    bob_wrote_first, entry, established, holds_grant_of, id, open_in, queue_ack, queued_for,
    send_id, send_id_at,
};
use super::*;

const SENT: u64 = crate::test_network::SENT_MS;

/// What the settle of a receiver does for the account of `peer` only: [`settle`] with that scope.
async fn settle_peer(owner: &Party, peer: &mut Party) -> usize {
    let account = peer.account_id();
    settle(owner, peer, Some(&account)).await
}

/// What the settle of a receiver does for `only` (`Receiver::settle_owed_acks`): lists the owed
/// acknowledgements of the accepted correspondents and queues each through the directory of
/// `peer`. Returns how many were queued.
pub(super) async fn settle(owner: &Party, peer: &mut Party, only: Option<&AccountId>) -> usize {
    let mut queued = 0;
    for due in owner.profile.owed_acks(only) {
        if queue_ack(owner, peer, due).await.is_some() {
            queued += 1;
        }
    }
    queued
}

/// Bob, who has a mailbox, read the texts `numbers` of Alice's request; none is accepted.
pub(super) async fn bob_read_a_request(numbers: &[u8]) -> (Party, Party) {
    let (alice, mut bob) = established().await;
    with_mailbox(&bob, b"public");
    for &number in numbers {
        let sealed = send_id(&alice, &mut bob, b"may I?", id(number)).await;
        assert_eq!(open(&bob, &sealed).unwrap().as_slice(), b"may I?");
    }
    (alice, bob)
}

/// How many acknowledgement copies `owner` still holds queued for `peer`, taken out.
fn queued_copies(owner: &Party, peer: &Party) -> usize {
    owner
        .profile
        .database
        .transaction(|transaction| {
            owner
                .profile
                .drop_queued_for_account(transaction, &peer.account_id())
        })
        .unwrap()
}

#[tokio::test]
async fn a_request_is_stored_owed_and_nothing_is_listed_or_queued_before_the_acceptance() {
    let (alice, mut bob) = established().await;
    with_mailbox(&bob, b"public");
    // Even a grant of her mailbox does not make a stranger acknowledged: acceptance decides.
    holds_grant_of(&bob, &alice);
    let sealed = send_id(&alice, &mut bob, b"may I?", id(7)).await;
    let mut inbox = bob
        .profile
        .inbox(clock())
        .reading(&bob.profile.use_for_tests(b"public"));

    let (received, replies) = open_in(&bob, &mut inbox, &sealed).unwrap();

    assert_eq!(received.as_slice(), b"may I?");
    assert!(replies.ack.is_none(), "a request is not acknowledged");
    assert!(matches!(entry(&bob, &alice, &id(7)), Some(Seen::Owed(_))));
    assert!(bob.profile.owed_acks(None).is_empty());
    assert_eq!(queued_for(&bob, &alice), 0);
}

#[tokio::test]
async fn a_declined_or_unanswered_request_with_a_grant_held_is_never_acknowledged() {
    let (mut alice, bob) = bob_read_a_request(&[7, 8]).await;
    holds_grant_of(&bob, &alice);

    let queued = settle(&bob, &mut alice, None).await;

    assert_eq!(queued, 0, "the sender is not an accepted correspondent");
    assert_eq!(queued_for(&bob, &alice), 0);
    for number in [1, 7, 8] {
        let kept = entry(&bob, &alice, &id(number));
        assert!(matches!(kept, Some(Seen::Owed(_))), "{number}: {kept:?}");
    }
}

#[tokio::test]
async fn accepting_alone_queues_nothing_and_the_next_settle_with_a_grant_held_queues_one_per_id() {
    let (mut alice, bob) = bob_read_a_request(&[7, 8]).await;

    bob.profile.accept_request_for_a_test(&alice.account_id());

    assert_eq!(queued_for(&bob, &alice), 0, "the add queues nothing");
    assert_eq!(
        settle_peer(&bob, &mut alice).await,
        0,
        "no grant of her mailbox is held yet: the entries stay owed"
    );
    assert!(matches!(entry(&bob, &alice, &id(7)), Some(Seen::Owed(_))));

    holds_grant_of(&bob, &alice);
    let queued = settle_peer(&bob, &mut alice).await;

    // The first text of the session and the two texts of the request: one each.
    assert_eq!(queued, 3);
    for number in [1, 7, 8] {
        let kept = entry(&bob, &alice, &id(number));
        assert!(
            matches!(kept, Some(Seen::Shown { .. })),
            "{number}: {kept:?}"
        );
    }
    assert_eq!(queued_copies(&bob, &alice), 3);
}

#[tokio::test]
async fn a_second_settle_or_a_reopen_sends_none() {
    let (mut alice, mut bob) = bob_read_a_request(&[7]).await;
    bob.profile.accept_request_for_a_test(&alice.account_id());
    holds_grant_of(&bob, &alice);
    assert_eq!(settle(&bob, &mut alice, None).await, 2);

    assert_eq!(settle(&bob, &mut alice, None).await, 0);
    bob.restart();
    assert_eq!(settle(&bob, &mut alice, None).await, 0);
    assert_eq!(settle_peer(&bob, &mut alice).await, 0);
    assert_eq!(queued_copies(&bob, &alice), 2, "one per id, once");
}

#[tokio::test]
async fn a_copy_re_delivered_while_the_id_is_owed_adds_no_entry_and_no_acknowledgement() {
    let (alice, mut bob) = established().await;
    with_mailbox(&bob, b"public");
    let request = send_id(&alice, &mut bob, b"may I?", id(7)).await;
    let resealed = send_id(&alice, &mut bob, b"may I?", id(7)).await;
    let mut inbox = bob
        .profile
        .inbox(clock())
        .reading(&bob.profile.use_for_tests(b"public"));
    open_in(&bob, &mut inbox, &request).unwrap();
    let before = entry(&bob, &alice, &id(7));
    bob.profile.accept_request_for_a_test(&alice.account_id());

    let second = open_in(&bob, &mut inbox, &resealed);

    assert!(matches!(second, Err(ReceiveError::AlreadyShown)));
    assert!(
        inbox.take_duplicate_ack().is_none(),
        "the settle owns an owed entry"
    );
    assert_eq!(entry(&bob, &alice, &id(7)), before, "no new entry");
    assert_eq!(queued_for(&bob, &alice), 0);
}

#[tokio::test]
async fn a_re_sealed_copy_that_decrypts_after_the_settle_gets_the_single_re_acknowledgement() {
    let (mut alice, mut bob) = established().await;
    with_mailbox(&bob, b"public");
    let request = send_id(&alice, &mut bob, b"may I?", id(7)).await;
    let resealed = send_id(&alice, &mut bob, b"may I?", id(7)).await;
    let mut inbox = bob
        .profile
        .inbox(clock())
        .reading(&bob.profile.use_for_tests(b"public"));
    open_in(&bob, &mut inbox, &request).unwrap();
    bob.profile.accept_request_for_a_test(&alice.account_id());
    holds_grant_of(&bob, &alice);
    assert_eq!(settle(&bob, &mut alice, None).await, 2);

    let second = open_in(&bob, &mut inbox, &resealed);

    assert!(matches!(second, Err(ReceiveError::AlreadyShown)));
    let due = inbox
        .take_duplicate_ack()
        .expect("the entry is shown and the sender accepted: one re-acknowledgement");
    assert!(queue_ack(&bob, &mut alice, due).await.is_some());
    // A replay of the same ciphertext never reaches the id: the session refuses it.
    assert!(open_in(&bob, &mut inbox, &resealed).is_err());
    assert!(inbox.take_duplicate_ack().is_none());
    assert_eq!(
        queued_copies(&bob, &alice),
        3,
        "one for the first text, two for the request: the settle and the re-acknowledgement"
    );
}

#[tokio::test]
async fn the_settle_queues_nothing_while_the_acknowledgement_share_is_full_and_the_entries_stay_owed()
 {
    let (mut alice, bob) = bob_read_a_request(&[7]).await;
    bob.profile.accept_request_for_a_test(&alice.account_id());
    holds_grant_of(&bob, &alice);
    fill_the_acknowledgement_share(&bob).await;

    let queued = settle(&bob, &mut alice, None).await;

    assert_eq!(
        queued, 0,
        "the share of the queue for acknowledgements is full"
    );
    for number in [1, 7] {
        let kept = entry(&bob, &alice, &id(number));
        assert!(matches!(kept, Some(Seen::Owed(_))), "{number}: {kept:?}");
    }
}

#[tokio::test]
async fn accepting_one_requester_settles_only_its_entries() {
    let (mut alice, mut bob) = established().await;
    with_mailbox(&bob, b"public");
    let mut carol = party("carol", 3).await;
    send(&bob, &mut carol, b"lost").await.unwrap();
    let from_carol = send_id(&carol, &mut bob, b"may I?", id(3)).await;
    assert_eq!(open(&bob, &from_carol).unwrap().as_slice(), b"may I?");
    for sender in [&alice, &carol] {
        holds_grant_of(&bob, sender);
    }

    bob.profile.accept_request_for_a_test(&alice.account_id());

    assert_eq!(
        settle(&bob, &mut alice, None).await,
        1,
        "Alice's first text"
    );
    assert_eq!(queued_for(&bob, &carol), 0);
    assert!(matches!(entry(&bob, &carol, &id(3)), Some(Seen::Owed(_))));

    bob.profile.accept_request_for_a_test(&carol.account_id());
    assert_eq!(settle_peer(&bob, &mut carol).await, 1);
    assert!(matches!(
        entry(&bob, &carol, &id(3)),
        Some(Seen::Shown { .. })
    ));
}

#[tokio::test]
async fn a_request_whose_contact_was_removed_before_the_grant_arrived_is_not_acknowledged() {
    let (mut alice, bob) = bob_read_a_request(&[7]).await;
    bob.profile.accept_request_for_a_test(&alice.account_id());
    bob.profile.delete_contact(&alice.account_id()).unwrap();
    holds_grant_of(&bob, &alice);

    let queued = settle(&bob, &mut alice, None).await;

    assert_eq!(queued, 0, "a removed contact is no correspondent");
    assert_eq!(queued_for(&bob, &alice), 0);
}

#[tokio::test]
async fn an_owed_entry_of_a_replaced_device_ends_without_a_send() {
    let (mut alice, bob) = bob_read_a_request(&[]).await;
    bob.profile.accept_request_for_a_test(&alice.account_id());
    holds_grant_of(&bob, &alice);
    // The entry of the first text was written for the key of Alice's device; a request text
    // written for another key (the device id was reused by a new holder) is never sent to, in
    // whichever network it is owed.
    for (number, network) in [(7, b"public"), (8, b"second")] {
        let name = owed_row_name(&alice.account_id(), &id(number));
        let mut value = vec![0x03];
        value.extend_from_slice(&5_u64.to_be_bytes());
        value.extend_from_slice(&6_u64.to_be_bytes());
        value.extend_from_slice(&[0xEE; 32]);
        value.push(alice.account.device_id().get());
        value.push(6);
        value.extend_from_slice(network);
        bob.plant_row_at(&name, &value);
    }

    let queued = settle(&bob, &mut alice, None).await;

    assert_eq!(queued, 1, "the first text only");
    for number in [7, 8] {
        assert_eq!(
            entry(&bob, &alice, &id(number)),
            Some(Seen::Shown {
                first_seen: 5,
                sender_time_ms: 6
            }),
            "settled with nothing sent"
        );
    }
    assert_eq!(queued_copies(&bob, &alice), 1);
}

#[tokio::test]
async fn a_request_blob_that_is_refused_writes_no_owed_entry() {
    let (alice, mut bob) = established().await;
    let before = bob
        .profile
        .database
        .names_with_prefix("seen-message.")
        .unwrap();
    // The watermark of Alice covers the time of the request copy.
    let mut mark = vec![0x01];
    mark.extend_from_slice(&(SENT + 5_000).to_be_bytes());
    bob.plant_row_at(&watermark_row_name(&alice.account_id()), &mark);
    let old = send_id_at(&alice, &mut bob, b"may I?", id(7), SENT).await;

    let refused = open(&bob, &old).err();

    assert!(
        matches!(refused, Some(ReceiveError::AtOrBelowWatermark)),
        "{refused:?}"
    );
    let after = bob
        .profile
        .database
        .names_with_prefix("seen-message.")
        .unwrap();
    assert_eq!(
        after.len(),
        before.len() + 1,
        "only the watermark record was added"
    );
    assert!(entry(&bob, &alice, &id(7)).is_none());
}

#[tokio::test]
async fn the_entry_is_written_for_the_account_of_the_bound_record() {
    let (alice, mut bob) = established().await;
    let carol = party("carol", 3).await;
    let sealed = send_id(&alice, &mut bob, b"may I?", id(7)).await;

    open(&bob, &sealed).unwrap();

    assert!(matches!(entry(&bob, &alice, &id(7)), Some(Seen::Owed(_))));
    assert!(entry(&bob, &carol, &id(7)).is_none());
}

#[tokio::test]
async fn a_first_message_from_the_intro_queue_of_a_stranger_is_stored_owed() {
    let (alice, mut bob) = bob_wrote_first().await;
    let first = send_id(&alice, &mut bob, b"may I?", id(7)).await;

    let (received, _held) = bob
        .profile
        .inbox(clock())
        .reading(&bob.profile.use_for_tests(b"public"))
        .read_from(&bob.account, &first, BlobSource::IntroQueue)
        .unwrap();

    assert_eq!(received.as_slice(), b"may I?");
    assert!(matches!(entry(&bob, &alice, &id(7)), Some(Seen::Owed(_))));
}

#[tokio::test]
async fn a_text_whose_accepted_state_cannot_be_read_is_stored_owed() {
    let (alice, mut bob) = established().await;
    let name = format!(
        "correspondent.v1.{}",
        pigeon_crypto::hex::encode(alice.account_id().as_bytes())
    );
    bob.plant_row_at(&name, &[9]);
    let sealed = send_id(&alice, &mut bob, b"hello", id(7)).await;
    let mut inbox = bob
        .profile
        .inbox(clock())
        .reading(&bob.profile.use_for_tests(b"public"));

    let (received, replies) = open_in(&bob, &mut inbox, &sealed).unwrap();

    assert_eq!(received.as_slice(), b"hello");
    assert!(replies.ack.is_none(), "an unreadable state sends nothing");
    let kept = entry(&bob, &alice, &id(7));
    assert!(matches!(kept, Some(Seen::Owed(_))), "{kept:?}");
}

/// Bob, who accepted Alice and Carol, holds a grant of each and an owed entry of each, with the
/// correspondent record of Carol damaged.
async fn bob_with_an_unreadable_correspondent() -> (Party, Party, Party) {
    let (alice, mut bob) = established().await;
    with_mailbox(&bob, b"public");
    let mut carol = party("carol", 3).await;
    send(&bob, &mut carol, b"lost").await.unwrap();
    let from_carol = send_id(&carol, &mut bob, b"may I?", id(3)).await;
    assert_eq!(open(&bob, &from_carol).unwrap().as_slice(), b"may I?");
    for sender in [&alice, &carol] {
        holds_grant_of(&bob, sender);
        bob.profile.accept_request_for_a_test(&sender.account_id());
    }
    let name = format!(
        "correspondent.v1.{}",
        pigeon_crypto::hex::encode(carol.account_id().as_bytes())
    );
    bob.plant_row_at(&name, &[9]);
    (alice, bob, carol)
}

#[tokio::test]
async fn an_unreadable_correspondent_record_does_not_stop_the_settle_of_the_other_accounts() {
    let (mut alice, bob, carol) = Box::pin(bob_with_an_unreadable_correspondent()).await;

    let for_every_account = settle(&bob, &mut alice, None).await;

    assert_eq!(for_every_account, 1, "Alice's first text, Carol skipped");
    assert!(
        matches!(entry(&bob, &carol, &id(3)), Some(Seen::Owed(_))),
        "the unreadable account stays owed"
    );
}

#[tokio::test]
async fn the_settle_of_one_named_account_reads_that_account_alone() {
    let (mut alice, bob, mut carol) = Box::pin(bob_with_an_unreadable_correspondent()).await;

    assert_eq!(
        settle_peer(&bob, &mut carol).await,
        0,
        "the unreadable account lists nothing and fails nothing"
    );
    assert_eq!(settle_peer(&bob, &mut alice).await, 1, "Alice's first text");
    assert!(matches!(entry(&bob, &carol, &id(3)), Some(Seen::Owed(_))));
}

#[tokio::test]
async fn a_damaged_contact_of_a_stranger_is_not_read_and_does_not_stop_the_settle() {
    let (mut alice, mut bob) = established().await;
    with_mailbox(&bob, b"public");
    let mut carol = party("carol", 3).await;
    send(&bob, &mut carol, b"lost").await.unwrap();
    let from_carol = send_id(&carol, &mut bob, b"may I?", id(3)).await;
    assert_eq!(open(&bob, &from_carol).unwrap().as_slice(), b"may I?");
    for sender in [&alice, &carol] {
        holds_grant_of(&bob, sender);
    }
    bob.profile.accept_request_for_a_test(&alice.account_id());
    bob.profile
        .damage_contact_record_for_tests(&carol.account_id());

    assert_eq!(
        settle(&bob, &mut alice, None).await,
        1,
        "Alice's first text; the stranger's contact is not read"
    );
    assert!(matches!(entry(&bob, &carol, &id(3)), Some(Seen::Owed(_))));
}

#[tokio::test]
async fn an_account_that_is_owed_nothing_costs_no_check_of_its_contact() {
    let (alice, bob) = bob_read_a_request(&[7]).await;
    let mut carol = party("carol", 3).await;
    send(&bob, &mut carol, b"hello").await.unwrap();
    let owed_and_signature_checks = |peer: &Party| {
        bob.profile.accept_request_for_a_test(&peer.account_id());
        work_count::reset();
        let owed = bob.profile.owed_acks(Some(&peer.account_id()));
        (owed.len(), work_count::take().classical_signature_checks)
    };

    assert_eq!(owed_and_signature_checks(&carol), (0, 0));

    // Control: the contact of an account that is owed something is read and verified.
    let (owed, checks) = owed_and_signature_checks(&alice);
    assert!(owed > 0 && checks > 0, "{owed} owed, {checks} checks");
}
