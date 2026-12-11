// SPDX-License-Identifier: AGPL-3.0-only
//! The grant-only answer to an accepted correspondent's message from the intro
//! queue (spec sections 4.5.5 and 4.5.8; state-table row W10, which row G13
//! heals through): bound B1 and the one function that runs the answer. The
//! token, the refusal of W10 and the port are the gate's
//! (`devices/grants/gate/answer.rs`).
//!
//! [`Profile::answer_intro`] runs in order and the first failing step ends it,
//! unmarked and with nothing logged: the refusal of W10 first, so no key is
//! opened and no node asked before it passed; bound B1, at most one answer per
//! (sender device address, network, own registration version) per open, in
//! memory, with the version read from the store now (without B1 two devices
//! would answer each other's answers within one open); an `IntroQueue` blob on
//! the stored session into the intro queue of the sender's device. The key is
//! marked only once a node stored the blob. Across opens the exchange ends at
//! the token: a control message whose grant this device already held at its
//! version mints none (`IntroAnswer::minted`).
//!
//! The answer goes to the intro queue only, never by `Put` with a grant held for
//! the sender: the grant names no node, and the node the answer is sent on has
//! just handed over the sender's intro blob, whose clear header names the
//! sender's account, so a `Put` there would tie the sender's mailbox to it (ADR
//! 0021 sections 2.13 and 2.16).

use std::sync::Arc;

use pigeon_core::{
    inbox::intro_answers::{AnswerKey, AnswerTurn},
    payload::SizeClass,
};
use pigeon_crypto::{clock::Clock, identity_records::device_list::RemoteDevice};
use pigeon_proto::identity_records::NetworkId;
use pigeon_store::received_grants::SenderDeviceAddress;

use super::device_send::Sealed;
use crate::{
    device_account::DeviceAccount,
    directory::DirectoryClient,
    port::DirectoryNode,
    profile::{
        Profile,
        devices::grants::{
            gate::{AnswerNode, IntroAnswer},
            send::SendContent,
        },
        directory::address::sender_address,
    },
};

impl Profile {
    /// Answers the message the token `answer` stands for with one grant-only
    /// send of this device's mailbox grant in `network` (module documentation);
    /// `directory` and `node` are the receiver's class N connections. Nothing
    /// is returned or logged: an answer that cannot go is dropped, the next
    /// intro message retries.
    pub(in crate::profile) async fn answer_intro<N: DirectoryNode>(
        &self,
        directory: &mut DirectoryClient<N>,
        account: &DeviceAccount,
        clock: &Arc<dyn Clock>,
        answer: IntroAnswer,
        network: &NetworkId,
        node: &mut dyn AnswerNode,
    ) {
        let sender = answer.into_sender();
        if !matches!(self.intro_answer_refusal(&sender, network), Ok(Ok(()))) {
            return;
        }
        let Some(turn) = self.begin_intro_answer(&sender, network) else {
            return;
        };
        let Some(blob) = self
            .seal_answer(
                directory,
                account,
                &sender,
                SendContent::grant_only(network, SizeClass::IntroQueue),
                clock,
            )
            .await
        else {
            return;
        };
        let Ok(permit) = self.refuse_sending_when_removed() else {
            return;
        };
        if node.send_intro(&sender, blob, permit).await.is_ok() {
            turn.stored();
        }
    }

    /// Step 2 of the answer: the turn of the key of `sender` in `network` at the
    /// registration version of this device's mailbox there, read from the
    /// store now. The mailbox is dropped at once: only the version is kept.
    fn begin_intro_answer(
        &self,
        sender: &RemoteDevice,
        network: &NetworkId,
    ) -> Option<AnswerTurn<'_, SenderDeviceAddress>> {
        let version = self
            .vault
            .mailbox(&self.database, network)
            .ok()??
            .registration_version();
        self.intro_answers.begin(AnswerKey::new(
            sender_address(sender.account_id(), sender.key()),
            network.clone(),
            version,
        ))
    }

    /// One grant-only blob of the content for `holder`, sealed on the session
    /// stored for it, or `None` when none may be sealed there.
    async fn seal_answer<N: DirectoryNode>(
        &self,
        directory: &mut DirectoryClient<N>,
        account: &DeviceAccount,
        holder: &RemoteDevice,
        content: SendContent<'_>,
        clock: &Arc<dyn Clock>,
    ) -> Option<Vec<u8>> {
        let sealed = self
            .seal_on_stored_session(
                account,
                directory,
                holder,
                &content,
                Arc::clone(clock),
                None,
            )
            .await;
        match sealed {
            Ok(Sealed::Blob(blob)) => Some(blob),
            Ok(Sealed::NoStoredSession) | Err(_) => None,
        }
    }
}
