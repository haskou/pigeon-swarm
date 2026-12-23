// SPDX-License-Identifier: AGPL-3.0-only
//! The setting that refuses the first messages of strangers (ADR 0021 section 2.7.1), against the
//! real `pigeon-node` binary: the sender sees the same state for a text that was refused, one whose
//! request was deleted and one that nobody read, and an account the user added gets through.

use super::*;
use pigeon_sdk::{DeliveryState, MessageRequestPageSize};

/// How many message requests `device` holds.
async fn requests(device: &Device) -> usize {
    let size = MessageRequestPageSize::new(10).unwrap();
    device
        .handle
        .message_requests(None, size)
        .await
        .unwrap()
        .total()
}

/// `device` reads its queues until nothing is left; no text comes out.
async fn reads_nothing(device: &Device) {
    for _ in 0..2 {
        assert!(device.handle.poll(device.receiver).await.unwrap().is_none());
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn the_sender_sees_the_same_state_for_a_refused_a_deleted_and_an_unread_message() {
    let (_node, address) = NodeProcess::identities_and_mailboxes();
    let roles = roles_of(&address);
    let alice = Device::start(&address, &roles).await;
    let refusing = Device::start(&address, &roles).await;
    let deleting = Device::start(&address, &roles).await;
    let unread = Device::start(&address, &roles).await;
    refusing.handle.set_refuse_strangers(true).await.unwrap();
    let mut sent = Vec::new();
    for to in [&refusing, &deleting, &unread] {
        let report = alice.send(&to.card, b"hello").await;
        assert_eq!(report.devices(), &[(to.account.device, Delivery::Intro)]);
        sent.push(report.copies()[0].id);
    }

    reads_nothing(&refusing).await;
    assert_eq!(deleting.next_message().await, b"hello");
    assert_eq!(requests(&deleting).await, 1);
    deleting
        .handle
        .delete_message_request(&alice.account.identity)
        .await
        .unwrap();
    reads_nothing(&deleting).await;
    reads_nothing(&alice).await;

    let states = alice.handle.outbox_states(sent).await.unwrap();
    let states: Vec<_> = states.into_iter().map(Result::unwrap).collect();
    assert_eq!(states, [Some(DeliveryState::Sent); 3]);
    assert_eq!(requests(&refusing).await, 0);
    refusing.handle.set_refuse_strangers(false).await.unwrap();
    reads_nothing(&refusing).await;
    assert_eq!(
        requests(&refusing).await,
        0,
        "the refused message was confirmed: the node does not hold it any more"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn an_account_the_user_added_gets_through_while_strangers_are_refused() {
    let (_node, address) = NodeProcess::identities_and_mailboxes();
    let (alice, bob) = two_devices(&address).await;
    bob.handle.add_contact(&alice.card).await.unwrap();
    bob.handle.set_refuse_strangers(true).await.unwrap();

    alice.send(&bob.card, b"it is me").await;

    assert_eq!(bob.next_message().await, b"it is me");
}
