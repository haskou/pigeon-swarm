// SPDX-License-Identifier: AGPL-3.0-only
//! The wait of `Receiver::receive` on the real node (ADR 0036 section 2.3): with the notify
//! streams up, a receiver that has nothing to read does not read, and a message that lands
//! while it waits comes out of `receive` at once. The two streams are the ones of the real
//! libp2p adapter against the real node; the reads are counted at the connector.

use std::time::Duration;

use pigeon_crypto::clock::Timer as _;
use pigeon_platform::timer::TokioTimer;
use pigeon_sdk::messenger::MIN_RECEIVE_POLL_INTERVAL;

use super::support::{Contact, Device, WAIT, bob_has_granted_alice, roles_of};
use crate::support::{message, node_process::NodeProcess, recording_connector::Recording};

/// How long the receiver idles before the message is written. At the floor of 500 ms a
/// receiver that polled would make about twelve rounds; one that waits on its streams makes one
/// after each subscribe.
const IDLE: Duration = Duration::from_secs(6);

/// The most rounds an idle receiver with both streams up makes in [`IDLE`]: the first and the
/// one after each of the two subscribes, with room for the node closing a stream once.
const IDLE_ROUNDS_AT_MOST: usize = 5;

/// The rounds so far: each reads the own mailbox once.
fn rounds(recording: &Recording) -> usize {
    recording
        .events()
        .iter()
        .filter(|event| event.what == "fetch")
        .count()
}

#[tokio::test(flavor = "multi_thread")]
async fn an_idle_receiver_with_its_streams_up_makes_few_rounds_and_a_message_that_lands_is_returned()
 {
    let (_node, address) = NodeProcess::identities_and_mailboxes();
    let (alice, bob) = (
        Contact::published_at(&address).await,
        Contact::published_at(&address).await,
    );
    let roles = roles_of(&address);
    let recording = Recording::new();
    let mut alice_device = Device::start(&alice, crate::support::connector(), &roles).await;
    let mut bob_device = Device::start(&bob, recording.clone(), &roles).await;
    bob_has_granted_alice(&mut alice_device, &mut bob_device).await;
    // A fresh receiver: it has the connections and streams of this test only.
    bob_device.restart_receiver().await;
    recording.clear();
    let card = bob_device.card.clone();

    let (received, idle_rounds) = tokio::join!(
        bob_device.inbox.receive(WAIT, MIN_RECEIVE_POLL_INTERVAL),
        async {
            TokioTimer.sleep(IDLE).await;
            let idle_rounds = rounds(&recording);
            alice_device.send(&card, b"while you wait").await;
            idle_rounds
        }
    );

    assert!(
        idle_rounds <= IDLE_ROUNDS_AT_MOST,
        "{idle_rounds} rounds in {IDLE:?} of idle"
    );
    assert_eq!(
        message(&bob.profile, received.unwrap()).as_slice(),
        b"while you wait"
    );
}
