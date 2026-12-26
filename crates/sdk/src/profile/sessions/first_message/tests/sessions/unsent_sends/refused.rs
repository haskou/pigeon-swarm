// SPDX-License-Identifier: AGPL-3.0-only
//! Every error of a send that an accepted contact can give leaves its unsent text byte for byte,
//! and with it nothing of the send.

use pigeon_core::outbox::{
    MAX_QUEUED_HEADER_BYTES, MAX_QUEUED_VALUE_BYTES,
    settings::{OutboxSettings, OutboxValues},
    state::Trigger,
};

use super::{
    super::{
        history::fill_to_the_conversation_bound,
        identity_change::{marks_a_change_of, verifies},
        pending_scene::remove_own_device,
        revoked_support::revoking_list,
    },
    *,
};
use crate::profile::{CopyRoute, QueueCopy};

/// What stands in the way of a send.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum InTheWay {
    /// The contact is verified and its identity is marked changed.
    ChangedKeysOfAVerifiedContact,
    /// The identity of the contact is marked changed, and no node answers: nothing is kept.
    ChangedKeysAndNoNode,
    NoActiveDevice,
    OwnDeviceRemoved,
    FullHistory,
    FullDevice,
    FullAccount,
    FullOutbox,
    FullBytes,
    FullAwaitingAccount,
    FullAwaiting,
}

const EVERY: [InTheWay; 11] = [
    InTheWay::ChangedKeysOfAVerifiedContact,
    InTheWay::ChangedKeysAndNoNode,
    InTheWay::NoActiveDevice,
    InTheWay::OwnDeviceRemoved,
    InTheWay::FullHistory,
    InTheWay::FullDevice,
    InTheWay::FullAccount,
    InTheWay::FullOutbox,
    InTheWay::FullBytes,
    InTheWay::FullAwaitingAccount,
    InTheWay::FullAwaiting,
];

/// The smallest count caps the ranges allow.
fn smallest_counts() -> OutboxSettings {
    OutboxSettings::new(OutboxValues {
        per_device: 16,
        per_account: 16,
        total: 32,
        awaiting_per_account: 16,
        awaiting_total: 32,
        ..OutboxValues::default()
    })
    .unwrap()
}

/// `count` copies to `device` that a node took and nobody acknowledged.
fn plant_awaiting(alice: &Party, device: &RemoteDevice, series: u8, count: u8) {
    for number in 0..count {
        let mut id = [series; 16];
        id[15] = number;
        let id = CoreMessageId::from_bytes(id);
        let now = alice.profile.outbox_now().unwrap();
        alice.profile.plant_queued_copy_for_tests(device, id, now);
        let taken = Trigger::NodeAccepted;
        alice.profile.end_queued_copy(device, &id, taken).unwrap();
    }
}

/// Queues copies to `device` until the bytes of the outbox have room for the unsent text that is
/// there and for no sealed copy.
fn fill_the_bytes(alice: &Party, device: &RemoteDevice) {
    let settings = OutboxSettings::new(OutboxValues {
        bytes: 16 * MAX_QUEUED_VALUE_BYTES as u64,
        ..OutboxValues::default()
    });
    alice.profile.set_outbox_settings(settings.unwrap());
    let unsent: usize = unsent_rows(alice).iter().map(|(_, row)| row.len()).sum();
    for number in 0..16 {
        let filler = QueueCopy::fresh(CopyRoute::Mailbox {
            network: b"public".to_vec(),
        });
        let less = if number == 0 { unsent } else { 0 };
        let blob = vec![7; MAX_QUEUED_VALUE_BYTES - MAX_QUEUED_HEADER_BYTES - less];
        let now = alice.profile.outbox_now().unwrap();
        alice
            .profile
            .queue_copy_for_tests(device, &filler, &blob, now)
            .unwrap();
    }
}

/// Puts `way` in the way of the sends of `run` to `bob` and gives the error a send must answer
/// with. `carol` and `dave` are other accounts.
async fn put_in_the_way(
    way: InTheWay,
    run: &Kept<'_>,
    bob: &Party,
    carol: &RemoteDevice,
    dave: &RemoteDevice,
) -> SdkError {
    let (alice, device) = (run.alice, bob.remote());
    match way {
        InTheWay::ChangedKeysOfAVerifiedContact => {
            verifies(alice, bob);
            marks_a_change_of(&alice.profile, bob);
            SdkError::VerifiedIdentityChanged
        }
        InTheWay::ChangedKeysAndNoNode => {
            marks_a_change_of(&alice.profile, bob);
            run.down();
            SdkError::Transport(crate::error::TransportError::TimedOut)
        }
        InTheWay::NoActiveDevice => {
            run.serve(revoking_list(bob, FIRST_VERSION + 1)).await;
            SdkError::NoActiveDevice
        }
        InTheWay::OwnDeviceRemoved => {
            remove_own_device(alice);
            SdkError::OwnDeviceRemoved
        }
        InTheWay::FullHistory => {
            fill_to_the_conversation_bound(alice, bob);
            SdkError::HistoryWrite(HistoryWriteError::ConversationFull)
        }
        InTheWay::FullDevice => {
            alice.profile.set_outbox_settings(smallest_device_cap());
            plant_copies(&alice.profile, &device, 100, 16);
            SdkError::OutboxFull(OutboxCap::Device)
        }
        InTheWay::FullAccount => {
            // The text of the send holds no place: the seven others and nine copies are sixteen.
            for _ in 0..7 {
                stored(run, b"another");
            }
            plant_copies(&alice.profile, &device, 100, 9);
            alice.profile.set_outbox_settings(smallest_counts());
            SdkError::OutboxFull(OutboxCap::Account)
        }
        InTheWay::FullOutbox => {
            plant_copies(&alice.profile, &device, 100, 15);
            plant_copies(&alice.profile, carol, 101, 16);
            plant_copies(&alice.profile, dave, 102, 1);
            alice.profile.set_outbox_settings(smallest_counts());
            SdkError::OutboxFull(OutboxCap::Total)
        }
        InTheWay::FullBytes => {
            fill_the_bytes(alice, carol);
            SdkError::OutboxFull(OutboxCap::Bytes)
        }
        InTheWay::FullAwaitingAccount => {
            alice.profile.set_outbox_settings(smallest_counts());
            plant_awaiting(alice, &device, 100, 16);
            SdkError::OutboxFull(OutboxCap::AwaitingAccount)
        }
        InTheWay::FullAwaiting => {
            alice.profile.set_outbox_settings(smallest_counts());
            plant_awaiting(alice, &device, 100, 15);
            plant_awaiting(alice, carol, 101, 16);
            plant_awaiting(alice, dave, 102, 1);
            SdkError::OutboxFull(OutboxCap::AwaitingTotal)
        }
    }
}

#[tokio::test]
async fn a_send_that_stored_nothing_leaves_the_unsent_text() {
    let (carol, dave) = (party("carol", 3).await, party("dave", 3).await);
    for way in EVERY {
        let clock = start();
        let (alice, bob, node) = parties(&clock).await;
        let mut run = Kept::stored(&alice, &bob, node, clock).await;
        let row = stored(&run, b"to bob");
        let expected = put_in_the_way(way, &run, &bob, &carol.remote(), &dave.remote()).await;
        let (unsent, before) = (unsent_rows(&alice), left_by(&run));

        let refused = Box::pin(send_unsent(&mut run, row)).await;

        assert_eq!(refused.unwrap_err(), expected, "{way:?}");
        assert_eq!(unsent_rows(&alice), unsent, "{way:?}");
        let after = left_by(&run);
        if way == InTheWay::OwnDeviceRemoved {
            assert_eq!(after.1, before.1, "no blob left a removed device");
        } else {
            assert_eq!(after, before, "{way:?}");
        }
    }
}

#[tokio::test]
async fn an_unsent_text_of_one_network_with_a_receiver_of_another_is_refused_with_no_request() {
    let clock = start();
    let (alice, bob, node) = parties(&clock).await;
    let mut run = Kept::stored(&alice, &bob, node, clock).await;
    let row = stored(&run, b"to bob");
    let private = SdkNetworkId::from_proto(network(b"private"));
    let own = std::mem::replace(
        &mut run.inbox,
        run.messenger
            .publish_inbox(&private, &roles())
            .await
            .unwrap(),
    );
    let (rows, requests) = (every_row_of(&alice), run.requests());

    let refused = send_unsent(&mut run, row).await.unwrap_err();

    assert_eq!(refused, SdkError::ReceiverOfAnotherNetwork);
    assert_eq!(
        run.send(b"a new text").await.unwrap_err(),
        SdkError::ReceiverOfAnotherNetwork
    );
    assert_eq!(
        run.resend().await.unwrap_err(),
        SdkError::ReceiverOfAnotherNetwork
    );
    let accepted = run
        .messenger
        .accept(&mut run.inbox, &run.card, &run.network)
        .await;
    assert_eq!(accepted.unwrap_err(), SdkError::ReceiverOfAnotherNetwork);
    assert_eq!(run.requests(), requests, "no node was asked");
    assert!(every_row_of(&alice) == rows, "the text stays as it was");
    run.inbox = own;
    send_unsent(&mut run, row).await.unwrap();
    assert_sent_once(&alice, &bob, row, "to bob");
}
