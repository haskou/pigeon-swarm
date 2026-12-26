// SPDX-License-Identifier: AGPL-3.0-only
//! A text is acknowledged only when the receiving device stored it (ADR 0021 section 2.6.2),
//! against the real `pigeon-node` binary. The history of the receiver is full for one
//! conversation: the text is shown once with the reason and no acknowledgement leaves, so the
//! sender seals it again after its wait. With room by then the second copy is stored and
//! acknowledged and the copy ends as acknowledged; with no room it is shown again, stays
//! unacknowledged and ends as failed at the sender.

use std::sync::Arc;

use pigeon_core::history::settings::{
    HistorySettings, HistoryValues, MIN_CONVERSATION_BYTES, MIN_PROFILE_BYTES,
};
use pigeon_crypto::clock::Clock;
use pigeon_proto::payload_envelope::MAX_TEXT_BYTES;
use pigeon_sdk::{DeliveryState, FailedReason, InboxOutcome, profile::HistoryWriteError};

use super::{
    WAIT,
    delivery_ack::{AheadClock, PAST_THE_FIRST_DELAY},
    reseal::{Device, PAST_THE_WAIT, Party, granted},
};
use crate::support::{
    node_process::NodeProcess, recording_connector::Recording, username::roles_of,
};

/// How many of the longest texts the smallest conversation bound holds: 17 (61 050 bytes charged
/// each) leave 10 726 bytes, so the next one passes the bound.
const FILLERS: usize = 17;

/// The next text `from` sent to `to`, read in an open that fetched the list of the sender, with
/// the reason its history row was not written.
async fn read_confirmed(
    to: &mut Device<'_>,
    from: &Device<'_>,
) -> (Vec<u8>, Option<HistoryWriteError>) {
    to.messenger
        .confirm_senders(&pigeon_sdk::NetworkId::public(), &from.card)
        .await
        .unwrap();
    loop {
        match to
            .inbox
            .receive(WAIT, super::MIN_RECEIVE_POLL_INTERVAL)
            .await
            .unwrap()
        {
            InboxOutcome::Control => {}
            InboxOutcome::Message(text, sender) => return (text.to_vec(), sender.history_error()),
            InboxOutcome::UnconfirmedMessage(_)
            | InboxOutcome::MessageRequest { .. }
            | InboxOutcome::Linking(_) => {
                panic!("a message of a confirmed sender was expected")
            }
        }
    }
}

/// Alice and Bob on one node, Bob's history at its smallest bounds and filled to the byte of his
/// conversation with Alice by her texts, every one of them acknowledged; then the text that the
/// history refuses is sent and read. Returns the id of that text.
struct Scene<'a> {
    alice: Device<'a>,
    bob: Device<'a>,
    bobs_clock: Arc<AheadClock>,
    lost: pigeon_sdk::messenger::MessageId,
}

async fn the_history_refuses_a_text<'a>(
    alice: &'a Party,
    bob: &'a Party,
    address: &str,
) -> Scene<'a> {
    let roles = roles_of(address);
    let bobs_clock = Arc::new(AheadClock::default());
    let mut alice_device = Device::on_the_system_clock(alice, Recording::new(), &roles).await;
    let mut bob_device = Device::start(
        bob,
        Recording::new(),
        &roles,
        Arc::clone(&bobs_clock) as Arc<dyn Clock>,
    )
    .await;
    granted(&mut alice_device, &mut bob_device).await;
    bob_device.next_control().await;
    alice_device.next_control().await;
    bob.profile.set_history_bounds_for_test(
        HistorySettings::new(HistoryValues {
            profile_bytes: MIN_PROFILE_BYTES,
            conversation_bytes: MIN_CONVERSATION_BYTES,
        })
        .unwrap(),
    );
    let filler = vec![b'x'; MAX_TEXT_BYTES];
    for _ in 0..FILLERS {
        let report = alice_device.send(&bob_device.card, &filler).await;
        assert!(report.taken_for_every_device(), "{report:?}");
        let (_, refused) = read_confirmed(&mut bob_device, &alice_device).await;
        assert_eq!(refused, None, "the text fits the bound");
    }

    let lost = alice_device
        .send(&bob_device.card, &vec![b'y'; MAX_TEXT_BYTES])
        .await;
    let (text, refused) = read_confirmed(&mut bob_device, &alice_device).await;
    assert_eq!(text.len(), MAX_TEXT_BYTES, "the text is handed out once");
    assert_eq!(refused, Some(HistoryWriteError::ConversationFull));

    // Bob answers what he stored: every acknowledgement is due, none is for the lost text.
    bobs_clock.move_ahead(PAST_THE_FIRST_DELAY);
    let sent = bob_device.resend(alice, &alice_device.card).await.sent();
    for _ in 0..sent {
        alice_device.next_control().await;
    }
    let lost_id = lost.copies()[0].id;
    assert_eq!(
        alice_device.state(&lost_id),
        DeliveryState::Sent,
        "no acknowledgement for a text that was not stored"
    );
    Scene {
        alice: alice_device,
        bob: bob_device,
        bobs_clock,
        lost: lost_id,
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn the_second_copy_of_a_text_the_full_history_refused_is_stored_and_acknowledged_once_there_is_room()
 {
    // The texts and their acknowledgements pass in a blink on a fast disk: the busy node raises
    // the default request bucket (10 a second, burst 20), which would drop the late ones.
    let (_node, address) = NodeProcess::busy_identities_and_mailboxes();
    let (alice, bob) = (
        Party::published_at(&[&address]).await,
        Party::published_at(&[&address]).await,
    );
    let mut scene = the_history_refuses_a_text(&alice, &bob, &address).await;
    bob.profile.delete_history(&alice.account_id).unwrap();

    alice.clock.advance(PAST_THE_WAIT);
    let report = scene.alice.resend(&bob, &scene.bob.card).await;
    assert_eq!(report.sent(), 1, "{report:?}");
    let (text, refused) = read_confirmed(&mut scene.bob, &scene.alice).await;

    assert_eq!(text.len(), MAX_TEXT_BYTES, "shown a second time");
    assert_eq!(refused, None, "and stored this time");
    scene.bobs_clock.move_ahead(2 * PAST_THE_FIRST_DELAY);
    assert_eq!(
        scene.bob.resend(&alice, &scene.alice.card).await.sent(),
        1,
        "the acknowledgement of the stored copy"
    );
    scene.alice.next_control().await;
    assert_eq!(scene.alice.state(&scene.lost), DeliveryState::Acknowledged);
}

#[tokio::test(flavor = "multi_thread")]
async fn the_second_copy_of_a_text_the_history_refuses_again_is_shown_again_and_ends_as_unacknowledged()
 {
    // The texts and their acknowledgements pass in a blink on a fast disk: the busy node raises
    // the default request bucket (10 a second, burst 20), which would drop the late ones.
    let (_node, address) = NodeProcess::busy_identities_and_mailboxes();
    let (alice, bob) = (
        Party::published_at(&[&address]).await,
        Party::published_at(&[&address]).await,
    );
    let mut scene = the_history_refuses_a_text(&alice, &bob, &address).await;

    alice.clock.advance(PAST_THE_WAIT);
    let report = scene.alice.resend(&bob, &scene.bob.card).await;
    assert_eq!(report.sent(), 1, "{report:?}");
    let (text, refused) = read_confirmed(&mut scene.bob, &scene.alice).await;

    assert_eq!(text.len(), MAX_TEXT_BYTES, "shown a second time");
    assert_eq!(refused, Some(HistoryWriteError::ConversationFull));
    scene.bobs_clock.move_ahead(2 * PAST_THE_FIRST_DELAY);
    assert_eq!(scene.bob.resend(&alice, &scene.alice.card).await.sent(), 0);
    alice.clock.advance(PAST_THE_WAIT);
    let ended = scene.alice.resend(&bob, &scene.bob.card).await;

    assert_eq!(ended.failed(), 1, "{ended:?}");
    assert_eq!(
        scene.alice.state(&scene.lost),
        DeliveryState::Failed(FailedReason::Unacknowledged)
    );
}
