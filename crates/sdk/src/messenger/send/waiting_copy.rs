// SPDX-License-Identifier: AGPL-3.0-only
//! A queued copy that waits for the intro queue (ADR 0021 section 2.6.2, rules 6, 9 and 10). The
//! flush offers it, with the same bytes, first to the mailbox of a usable grant when it starts a
//! session, then to every intro node of the target, in the order of
//! [`CardNodes::starting_at`](super::CardNodes::starting_at): the bytes are bound to the
//! device and its session, not to a node. A text that starts no session, which no node takes now
//! while a usable grant is held, is sealed once more, for the mailbox of that grant, in the place
//! it has in the queue.

use pigeon_core::outbox::{
    attempt::Attempt as CopyAttempt,
    state::{DeliveryState as CoreState, DropReason, Trigger},
};
use pigeon_crypto::{
    identity_records::device_list::RemoteDevice, session::record::SessionRecordAddress,
};
use pigeon_proto::identity_records::NetworkId;
use pigeon_store::{outbox::QueuedCopy, received_grants::ReceivedGrant};

use super::{
    Content, Target,
    answers::PutOutcome,
    outbox::{Attempt, attempt_of},
    reseal::ResealPass,
    routes::{IntroSent, starts_session},
};
use crate::{
    error::SdkError,
    messenger::{Messenger, Receiver},
    port::{DirectoryConnector, DirectoryNode, NodeConnector},
    profile::{CopyRoute, QueueCopy},
    size_class::SizeClass,
};

/// What the intro nodes of a target did with one waiting copy.
enum Offered {
    /// A node took it.
    Taken,
    /// No node took it, and one at least gave no ticket or had no room.
    NotNow,
    /// No node took it, and one at least did not answer.
    Unanswered,
    /// Every node refused it for good.
    Refused,
}

/// The text of a queued copy, read from its history row to be sealed again under the id of the
/// copy.
pub(super) struct TextOfCopy<'a> {
    copy: &'a QueuedCopy,
    sent_ms: u64,
    text: zeroize::Zeroizing<Vec<u8>>,
}

impl TextOfCopy<'_> {
    /// What a new seal of the text for `device` in `network` needs.
    pub(super) fn target<'t>(
        &'t self,
        device: &'t RemoteDevice,
        network: &'t NetworkId,
    ) -> Target<'t> {
        Target {
            peer: device.account_id(),
            device_id: device.device_id(),
            network,
            content: Content::Reseal {
                text: self.text.as_slice(),
                id: *self.copy.id(),
                history_index: self.copy.attempt().history_index(),
                sent_ms: self.sent_ms,
                silent: None,
            },
        }
    }
}

impl<'profile, C: NodeConnector + DirectoryConnector> Messenger<'profile, C> {
    /// One attempt to send the stored intro `copy` of `device`, sealed for the node `custodian`
    /// (module documentation).
    pub(super) async fn send_waiting_copy<N: DirectoryNode>(
        &self,
        inbox: &mut Receiver<'profile, C::Own, C::Outbound>,
        pass: &mut ResealPass<'_, N>,
        device: &RemoteDevice,
        custodian: &[u8],
        copy: &QueuedCopy,
    ) -> Result<Attempt, SdkError> {
        let mut grant = self.usable_grant(inbox, device, pass.network)?;
        if starts_session(copy)
            && let Some(grant) = grant.take()
        {
            match self
                .put_with_recovery(inbox, device, pass.network, &grant, copy.blob())
                .await?
            {
                PutOutcome::Denied => {
                    // The recovery read the own mailbox: an acknowledgement in it ended the copy,
                    // and no node gets it any more.
                    let address = SessionRecordAddress::of(device)?;
                    let state = self.profile.queue_state(&address, copy.id())?;
                    if !matches!(state, Some(CoreState::Queued(_))) {
                        return Ok(Attempt::LookAgain);
                    }
                }
                settled @ (PutOutcome::Taken | PutOutcome::Failed(_)) => {
                    return attempt_of(&settled);
                }
            }
        }
        let offered = self.offer_copy(pass, device, custodian, copy).await?;
        match (offered, grant) {
            (Offered::Taken, _) => Ok(Attempt::Intro),
            // The mailbox refuses the padding of this copy, and the copy would hold the texts that
            // the grant serves.
            (Offered::NotNow | Offered::Refused, Some(grant)) => {
                self.put_text_of(inbox, pass, device, &grant, copy).await
            }
            (Offered::Refused, None) => Ok(Attempt::Refused),
            (Offered::NotNow | Offered::Unanswered, _) => Ok(Attempt::Retry),
        }
    }

    /// Offers the bytes of `copy` to the intro nodes of the target one after another, each once,
    /// until one takes them.
    async fn offer_copy<N: DirectoryNode>(
        &self,
        pass: &ResealPass<'_, N>,
        device: &RemoteDevice,
        custodian: &[u8],
        copy: &QueuedCopy,
    ) -> Result<Offered, SdkError> {
        let mut offered = Offered::Refused;
        for address in pass.nodes.starting_at(Some(custodian)) {
            let blob = copy.blob().to_vec();
            let sent = self.send_intro_blob(pass.network, address, device, blob, None);
            match sent.await? {
                IntroSent::Taken => return Ok(Offered::Taken),
                IntroSent::NotNow => offered = Offered::NotNow,
                IntroSent::Refused => {}
                IntroSent::Unreached(_) | IntroSent::Failed(_) | IntroSent::Unsealed(_) => {
                    if matches!(offered, Offered::Refused) {
                        offered = Offered::Unanswered;
                    }
                }
            }
        }
        Ok(offered)
    }

    /// The text of the intro `copy`, sealed once for the mailbox of `grant` in the place of the
    /// copy, and put there. A control copy has no text and ends. A seal that fails leaves the copy
    /// as it is.
    async fn put_text_of<N: DirectoryNode>(
        &self,
        inbox: &mut Receiver<'profile, C::Own, C::Outbound>,
        pass: &mut ResealPass<'_, N>,
        device: &RemoteDevice,
        grant: &ReceivedGrant,
        copy: &QueuedCopy,
    ) -> Result<Attempt, SdkError> {
        if matches!(copy.attempt(), CopyAttempt::Control) {
            return Ok(Attempt::Refused);
        }
        let Some(text) = self.text_of_copy(device, copy)? else {
            return Ok(Attempt::Dropped);
        };
        let route = CopyRoute::Mailbox {
            network: pass.network.as_bytes().to_vec(),
        };
        let blob = match self
            .seal(
                pass.directory,
                &text.target(device, pass.network),
                SizeClass::MailboxPut,
                Some(&QueueCopy::rerouted(*copy.id(), route)),
            )
            .await
        {
            Ok(blob) => blob,
            Err(SdkError::OwnDeviceRemoved) => return Err(SdkError::OwnDeviceRemoved),
            Err(_) => return Ok(Attempt::Retry),
        };
        let outcome = self
            .put_with_recovery(inbox, device, pass.network, grant, &blob)
            .await?;
        attempt_of(&outcome)
    }

    /// The text of the queued text `copy` of `device`, from its history row. `None` when that row
    /// is gone: there is nothing left to send, and the copy ended here.
    pub(super) fn text_of_copy<'a>(
        &self,
        device: &RemoteDevice,
        copy: &'a QueuedCopy,
    ) -> Result<Option<TextOfCopy<'a>>, SdkError> {
        let index = copy.attempt().history_index();
        let Some(message) = self.profile.sent_message(device.account_id(), index)? else {
            self.profile.end_queued_copy(
                device,
                copy.id(),
                Trigger::Dropped(DropReason::HistoryGone),
            )?;
            return Ok(None);
        };
        Ok(Some(TextOfCopy {
            copy,
            sent_ms: message.time_ms(),
            text: message.into_text(),
        }))
    }
}
