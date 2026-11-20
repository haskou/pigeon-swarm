// SPDX-License-Identifier: AGPL-3.0-only
//! The messages between B and the devices of A that the flow starts from, all
//! through the product's `Messenger` (the sequence of F06, `f06_link_device.rs`,
//! step 6, with the second device in the place of the new device):
//!
//! 1. B sends the card of the account A a first message: no grant exists, so every
//!    device of A gets it through its intro queue;
//! 2. the first and the second device read it (the message is confirmed to the
//!    node only by the next read of the same receiver, so the blob stays in the
//!    intro queue), and each accepts B: its grant reaches B by a grant-only `Put`
//!    into the mailbox B granted;
//! 3. B sends again: the first and the second device are written to by `Put` into
//!    their mailboxes, and a third device by its intro queue;
//! 4. the second device seals `LATE_MESSAGES` messages for B, with the `Put`s kept
//!    back by its connector: sealed before the revocation, delivered after it.

// Integration tests are separate crates, so the `allow-*-in-tests` keys of
// `clippy.toml` do not reach their helper functions (PS-111).
#![allow(clippy::unwrap_used, clippy::expect_used, dead_code)]
#![allow(
    clippy::large_futures,
    reason = "the messaging futures hold a libp2p connection and the sessions; the test awaits them once, on its own stack"
)]

use std::{sync::Arc, time::Duration};

use pigeon_crypto::intro_queue_key::intro_queue_key;
use pigeon_platform::clock::SystemClock;
use pigeon_sdk::{
    InboxOutcome, Messenger,
    messenger::{Delivery, MIN_RECEIVE_POLL_INTERVAL, Receiver},
    port::{IntroNode, OwnMailboxNode},
};

use super::{
    LATE_MESSAGES, node_store,
    tap::Actor,
    world::{BUNDLE_NODE, World, account_roles, contact_roles, network},
};

/// What B writes first, and then again.
const TEXT_ONE: &[u8] = b"F07 first message, contact to the account";
const TEXT_TWO: &[u8] = b"F07 second message, contact to the account";
/// How long a device may wait for a message that was already sent.
const MESSAGE_WAIT: Duration = Duration::from_secs(60);

/// The text of late message `index`.
fn late_text(index: usize) -> Vec<u8> {
    format!("F07 late message {index} of the second device").into_bytes()
}

/// The next text `inbox` yields, its sender confirmed or not, skipping control
/// messages.
async fn text_of<N: OwnMailboxNode, I: IntroNode>(inbox: &mut Receiver<'_, N, I>) -> Vec<u8> {
    loop {
        match inbox
            .receive(MESSAGE_WAIT, MIN_RECEIVE_POLL_INTERVAL)
            .await
            .unwrap()
        {
            InboxOutcome::Message(plaintext, _) | InboxOutcome::UnconfirmedMessage(plaintext) => {
                return plaintext.to_vec();
            }
            InboxOutcome::Control => {}
            InboxOutcome::Linking(_) => panic!("the linking took a blob of a messaging step"),
        }
    }
}

/// Waits until `inbox` yields a control message (a grant-only message).
async fn control_of<N: OwnMailboxNode, I: IntroNode>(inbox: &mut Receiver<'_, N, I>) {
    match inbox
        .receive(MESSAGE_WAIT, MIN_RECEIVE_POLL_INTERVAL)
        .await
        .unwrap()
    {
        InboxOutcome::Control => {}
        InboxOutcome::Message(..) | InboxOutcome::UnconfirmedMessage(_) => {
            panic!("a grant-only message was expected, a text arrived")
        }
        InboxOutcome::Linking(_) => panic!("the linking took a blob of a messaging step"),
    }
}

impl World {
    /// Steps 1 to 4 of the module documentation.
    pub async fn establish_messages(&self) {
        let clock = || Arc::new(SystemClock);
        let (first, second, contact) = (&self.first, &self.second, &self.contact);
        let first_m = Messenger::new(self.wire.tap(Actor::First), &first.profile, clock()).unwrap();
        let second_m =
            Messenger::new(self.wire.tap(Actor::Second), &second.profile, clock()).unwrap();
        let contact_m =
            Messenger::new(self.wire.tap(Actor::Contact), &contact.profile, clock()).unwrap();
        let first_roles = account_roles(&self.addresses);
        let second_roles = account_roles(&self.addresses);
        let contact_nodes = contact_roles(&self.addresses);
        let mut first_inbox = first_m
            .publish_inbox(&network(), &first_roles)
            .await
            .unwrap();
        let mut second_inbox = second_m
            .publish_inbox(&network(), &second_roles)
            .await
            .unwrap();
        // The third device opens its inbox so that its mailbox, bundle and queue
        // exist; it reads nothing.
        let third_m = self.third.as_ref().map(|third| {
            Messenger::new(self.wire.tap(Actor::Third), &third.profile, clock()).unwrap()
        });
        let _third_inbox = match &third_m {
            Some(messenger) => Some(
                messenger
                    .publish_inbox(&network(), &account_roles(&self.addresses))
                    .await
                    .unwrap(),
            ),
            None => None,
        };
        let mut contact_inbox = contact_m
            .publish_inbox(&network(), &contact_nodes)
            .await
            .unwrap();
        let account_card = first_m.contact_card(&first_roles).await.unwrap();
        let contact_card = contact_m.contact_card(&contact_nodes).await.unwrap();

        // 1. The first message, by the intro queues, to every device.
        let sent = contact_m
            .send(&mut contact_inbox, &account_card, &network(), TEXT_ONE)
            .await
            .unwrap();
        assert!(
            sent.devices()
                .iter()
                .all(|(_, delivery)| *delivery == Delivery::Intro),
            "no grant exists yet: every device gets the first message through its intro queue"
        );

        // 2. Both read it and accept the contact.
        assert_eq!(text_of(&mut first_inbox).await, TEXT_ONE);
        assert_eq!(text_of(&mut second_inbox).await, TEXT_ONE);
        first_m
            .accept(&mut first_inbox, &contact_card, &network())
            .await
            .unwrap();
        second_m
            .accept(&mut second_inbox, &contact_card, &network())
            .await
            .unwrap();
        control_of(&mut contact_inbox).await;
        control_of(&mut contact_inbox).await;

        // 3. The second message: `Put` where a grant is held.
        let again = contact_m
            .send(&mut contact_inbox, &account_card, &network(), TEXT_TWO)
            .await
            .unwrap();
        for device in [first.profile.device_id(), second.profile.device_id()] {
            assert!(
                again.devices().contains(&(device, Delivery::Put)),
                "the device that granted its mailbox is written to by Put"
            );
        }

        // 4. The late messages of the second device, sealed and not delivered.
        self.wire.hold_puts(Actor::Second);
        for index in 0..LATE_MESSAGES {
            second_m
                .send(
                    &mut second_inbox,
                    &contact_card,
                    &network(),
                    &late_text(index),
                )
                .await
                .unwrap();
        }
        self.wire.release_puts(Actor::Second);
        assert_eq!(self.wire.held_puts(Actor::Second).len(), LATE_MESSAGES);

        let queue = intro_queue_key(
            second.account_id.as_bytes(),
            second.profile.device_id().get(),
        );
        assert_eq!(
            node_store::intro_blobs(self.data_dir(BUNDLE_NODE), &queue),
            1,
            "the intro queue of the second device holds the first message, unconfirmed"
        );
    }
}
