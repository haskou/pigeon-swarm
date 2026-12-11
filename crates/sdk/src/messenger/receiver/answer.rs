// SPDX-License-Identifier: AGPL-3.0-only
//! The grant-only answer to an accepted correspondent's message from the intro
//! queue (spec section 4.5.5, way 2, third bullet; section 4.5.8, "A contact
//! that lost its grant"; state-table row W10).
//!
//! The receiver only hands its connections on: the token of the answer goes, by
//! value, to the grant gate (`Profile::answer_intro`, `sessions/intro_answer.rs`),
//! which decides, seals, delivers and marks. The answer runs on the receiver's
//! task, inside the poll, after the receive-side R3 of the same blob.
//!
//! The answer is delivered on the class N connection the receiver reads its
//! intro queue on (ADR 0021 section 2.13), never on the class U connection of
//! the own mailbox, and only into the intro queue of the sender's device: never
//! by `Put` (ADR 0021 section 2.16).

use std::{future::Future, pin::Pin};

use pigeon_crypto::identity_records::device_list::RemoteDevice;

use super::Receiver;
use crate::{
    error::IntroSendError,
    port::{IntroNode, OwnMailboxNode, SendPermit},
    profile::devices::grants::gate::{AnswerNode, IntroAnswer},
};

/// The class N connection of a receiver as the gate's [`AnswerNode`].
struct IntroConnection<'receiver, I> {
    node: &'receiver mut I,
}

impl<I: IntroNode> AnswerNode for IntroConnection<'_, I> {
    fn send_intro<'call>(
        &'call mut self,
        device: &'call RemoteDevice,
        blob: Vec<u8>,
        permit: SendPermit<'call>,
    ) -> Pin<Box<dyn Future<Output = Result<(), IntroSendError>> + 'call>> {
        Box::pin(self.node.send_intro(device, blob, permit))
    }
}

impl<N: OwnMailboxNode, I: IntroNode> Receiver<'_, N, I> {
    /// Hands `answer` to the grant gate with the receiver's class N directory
    /// connection and its class N connection, for the network of the mailbox
    /// it reads. Without a directory connection nothing is answered, as a
    /// correspondent's held grant is dropped then.
    pub(super) async fn answer_intro(&mut self, answer: IntroAnswer) {
        let Some(answerer) = self
            .directory
            .as_mut()
            .and_then(|directory| directory.intros())
        else {
            return;
        };
        let mut node = IntroConnection {
            node: &mut self.intro_node,
        };
        answerer
            .answer_intro(
                self.profile,
                self.account.as_ref(),
                &self.clock,
                answer,
                self.mailbox.network(),
                &mut node,
            )
            .await;
    }
}
