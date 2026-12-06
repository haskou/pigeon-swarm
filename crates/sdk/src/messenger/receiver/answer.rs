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
//! the own mailbox. That connection can `Put` only when the receiver was made
//! over a node connector ([`Receiver::over`]): the bound that makes it a
//! mailbox writer is kept there as [`PutOn`], so the read path keeps its type
//! parameters.

use std::{future::Future, pin::Pin, sync::Arc};

use pigeon_crypto::{
    clock::Clock, identity_records::device_list::RemoteDevice, mailbox_write_proof::PutSigner,
};
use pigeon_proto::mailbox_id::MailboxId;

use super::Receiver;
use crate::{
    error::{IntroSendError, SdkError, TransportError},
    messenger::timestamp_ms,
    port::{IntroNode, OutboundNode, OwnMailboxNode, PutPermit, SendPermit},
    profile::devices::grants::gate::{AnswerNode, IntroAnswer},
};

/// The `Put` of the class N connection `I`, kept by a receiver whose connection
/// writes into mailboxes.
pub(super) type PutOn<I> =
    for<'call> fn(
        &'call mut I,
        &'call MailboxId,
        Vec<u8>,
        &'call dyn PutSigner,
        u64,
        PutPermit<'call>,
    ) -> Pin<Box<dyn Future<Output = Result<(), TransportError>> + 'call>>;

/// The `Put` of a connection that writes into mailboxes, as a [`PutOn`].
pub(super) fn put_on<'call, I: OutboundNode>(
    node: &'call mut I,
    mailbox: &'call MailboxId,
    blob: Vec<u8>,
    write_key: &'call dyn PutSigner,
    timestamp_ms: u64,
    permit: PutPermit<'call>,
) -> Pin<Box<dyn Future<Output = Result<(), TransportError>> + 'call>> {
    Box::pin(node.put(mailbox, blob, write_key, timestamp_ms, permit))
}

/// The class N connection of a receiver as the gate's [`AnswerNode`]: the
/// timestamp of a `Put` comes from the receiver's clock.
struct IntroConnection<'receiver, I> {
    node: &'receiver mut I,
    put: Option<PutOn<I>>,
    clock: &'receiver Arc<dyn Clock>,
}

impl<I: IntroNode> AnswerNode for IntroConnection<'_, I> {
    fn put<'call>(
        &'call mut self,
        mailbox: &'call MailboxId,
        blob: Vec<u8>,
        write_key: &'call dyn PutSigner,
        permit: PutPermit<'call>,
    ) -> Pin<Box<dyn Future<Output = Result<(), SdkError>> + 'call>> {
        // Only a receiver built from parts in a test has no `Put`: its answer
        // with a grant ends here, unmarked.
        let Some(put) = self.put else {
            return Box::pin(std::future::ready(Err(SdkError::Transport(
                TransportError::UnexpectedResponse,
            ))));
        };
        let timestamp = timestamp_ms(self.clock.as_ref());
        Box::pin(async move {
            put(self.node, mailbox, blob, write_key, timestamp?, permit).await?;
            Ok(())
        })
    }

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
            put: self.put,
            clock: &self.clock,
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
