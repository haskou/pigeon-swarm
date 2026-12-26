// SPDX-License-Identifier: AGPL-3.0-only
//! The grant-only answer to an accepted correspondent's message from the intro
//! queue (spec section 4.5.5, way 2, third bullet; section 4.5.8, "A contact
//! that lost its grant"; state-table row W10).
//!
//! The receiver only hands its connections on: the token of the answer is lent to
//! the grant gate (`Profile::answer_intro`, `sessions/intro_answer.rs`), which
//! decides, seals, delivers and marks, and leaves a device that did not get the
//! answer to the fan-out. The answer is a work of `after_open`, after the
//! receive-side R3 of the same blob.
//!
//! The answer is delivered on the class N connection the receiver reads its
//! intro queue on (ADR 0021 section 2.13), never on the class U connection of
//! the own mailbox, and only into the intro queue of the sender's device: never
//! by `Put` (ADR 0021 section 2.16).

use std::{future::Future, pin::Pin};

use pigeon_crypto::identity_records::device_list::RemoteDevice;

use super::after_open::Desk;
use crate::{
    error::IntroSendError,
    port::{IntroNode, SendPermit},
    profile::devices::grants::{gate::AnswerNode, receive::AnswerEnd},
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
        Box::pin(self.node.send_intro_on(device, blob, permit))
    }
}

impl<I: IntroNode> Desk<'_, '_, I> {
    /// The answer of the oldest entry, on the class N connections. Without a directory connection
    /// nothing is answered.
    pub(super) async fn answer(&mut self) -> AnswerEnd {
        let answer = self
            .work
            .entries
            .front_mut()
            .and_then(|entry| entry.answer.as_mut());
        let answerer = self
            .directory
            .as_mut()
            .and_then(|directory| directory.intros());
        let (Some(answer), Some(answerer)) = (answer, answerer) else {
            return AnswerEnd::Over;
        };
        let mut connection = self
            .queue_node
            .as_deref_mut()
            .map(|node| IntroConnection { node });
        let node = connection.as_mut().map(|node| node as &mut dyn AnswerNode);
        answerer
            .answer_intro(
                self.profile,
                self.account,
                self.clock,
                answer,
                self.network,
                node,
            )
            .await
    }
}
