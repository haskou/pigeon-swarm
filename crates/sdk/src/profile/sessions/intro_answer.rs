// SPDX-License-Identifier: AGPL-3.0-only
//! The grant-only answer to a message of an accepted correspondent from the intro queue (ADR 0021
//! section 2.7.1; state-table row W10). The token, the refusal of W10 and the port are the gate's
//! (`devices/grants/gate/answer.rs`).
//!
//! [`Profile::answer_intro`] runs in order, with nothing logged: the refusal of W10, before a key
//! is opened or a node asked; bound B1, one answer per (sender device, network, own registration
//! version) in an open, so that two devices do not answer each other's answers; one blob, sealed
//! once on the stored session and kept until its delivery ended. A device that no node took it for,
//! as one at another node, is written down for the fan-out ([`Profile::rearm_device`]).
//!
//! It goes to the intro queue only, never by `Put`: the node it is sent on just handed over the
//! sender's blob, whose clear header names the account, so a `Put` there would tie the sender's
//! mailbox to it (ADR 0021 sections 2.13 and 2.16).

use std::sync::Arc;

use pigeon_core::{inbox::intro_answers::AnswerKey, payload::SizeClass};
use pigeon_crypto::{clock::Clock, identity_records::device_list::RemoteDevice};
use pigeon_proto::identity_records::NetworkId;

use super::device_send::Sealed;
use crate::{
    device_account::DeviceAccount,
    directory::DirectoryClient,
    port::DirectoryNode,
    profile::{
        Profile, UseOfNetwork,
        devices::grants::{
            gate::AnswerNode,
            receive::{AnswerEnd, PendingAnswer},
            send::SendContent,
        },
        directory::address::sender_address,
    },
};

impl Profile {
    /// Answers the message the token of `answer` stands for with one grant-only
    /// send of this device's mailbox grant in the network of `used` (module documentation);
    /// `directory` and `node` are the receiver's class N connections. Nothing
    /// is logged. An answer that does not go out leaves the device to the fan-out; one that could
    /// not be written down either is tried again at the next intro message. A call that is dropped
    /// marks and writes nothing: the next one checks everything again and sends the same bytes.
    pub(in crate::profile) async fn answer_intro<N: DirectoryNode>(
        &self,
        directory: &mut DirectoryClient<N>,
        account: &DeviceAccount,
        clock: &Arc<dyn Clock>,
        answer: &mut PendingAnswer,
        used: &UseOfNetwork,
        node: Option<&mut dyn AnswerNode>,
    ) -> AnswerEnd {
        let network = used.as_proto();
        let sender = *answer.token.sender();
        if !matches!(self.intro_answer_refusal(&sender, network), Ok(Ok(()))) {
            return AnswerEnd::Over;
        }
        // The version that is sealed already, else the one of now.
        let sealed_at = answer.sealed.as_ref().map(|(version, _)| *version);
        let Some(version) = sealed_at.or_else(|| self.own_registration_version(network)) else {
            return AnswerEnd::Over;
        };
        let Some(turn) = self.intro_answers.begin(AnswerKey::new(
            sender_address(sender.account_id(), sender.key()),
            network.clone(),
            version,
        )) else {
            return AnswerEnd::Over;
        };
        if answer.sealed.is_none() {
            let content = SendContent::grant_only(used, SizeClass::IntroQueue);
            let sealed = self.seal_answer(directory, account, &sender, content, clock);
            answer.sealed = sealed.await.map(|blob| (version, blob));
        }
        let Ok(permit) = self.permit_in(used) else {
            return AnswerEnd::Over;
        };
        let is_stored = match (&answer.sealed, node) {
            (Some((_, blob)), Some(node)) => {
                node.send_intro(&sender, blob.clone(), permit).await.is_ok()
            }
            (Some(_), None) => return AnswerEnd::NeedsNode,
            (None, _) => false,
        };
        // No wait between the end of the send and the record: a call that is dropped has neither.
        if is_stored || matches!(self.rearm_device(&sender, used), Ok(true)) {
            turn.stored();
        }
        AnswerEnd::Over
    }

    /// The registration version of this device's mailbox in `network`, read
    /// from the store now. The mailbox is dropped at once: only the version is
    /// kept.
    fn own_registration_version(&self, network: &NetworkId) -> Option<u64> {
        let mailbox = self.vault.mailbox(&self.database, network).ok()??;
        Some(mailbox.registration_version())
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
