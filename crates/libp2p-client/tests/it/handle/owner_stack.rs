// SPDX-License-Identifier: AGPL-3.0-only
//! The stack of the owner thread under a deep command: a send that finds an acknowledgement queued
//! ahead of it, seals the text behind it and hands both to the node over a new connection. This
//! crate runs on the stack of the product (`OWNER_STACK_BYTES` of the handle); only the unit tests
//! of `pigeon-sdk` run on half of it, and there `owner_stack.rs` sends the same over the doubles.

use pigeon_sdk::{DeliveryState, messenger::Delivery};

use super::{network, two_devices};
use crate::support::node_process::NodeProcess;

#[tokio::test(flavor = "multi_thread")]
async fn a_send_behind_a_waiting_acknowledgement_fits_the_stack_of_the_product() {
    let (_node, address) = NodeProcess::identities_and_mailboxes();
    let (alice, bob) = two_devices(&address).await;
    alice.send(&bob.card, b"first").await;
    assert_eq!(bob.next_message().await, b"first");
    bob.handle
        .accept(bob.receiver, &alice.card, &network())
        .await
        .unwrap()
        .into_reply()
        .unwrap();
    alice.next_control().await;
    bob.next_control().await;
    let question = alice.send(&bob.card, b"question").await;
    assert_eq!(bob.next_message().await, b"question");

    let answer = bob.send(&alice.card, b"answer").await;

    assert_eq!(answer.devices(), &[(alice.account.device, Delivery::Put)]);
    assert_eq!(alice.next_message().await, b"answer");
    let id = question.copies()[0].id;
    assert_eq!(
        alice.handle.outbox_state(id).await.unwrap(),
        Some(DeliveryState::Acknowledged),
        "the acknowledgement waited in the outbox and went ahead of the answer"
    );
}
