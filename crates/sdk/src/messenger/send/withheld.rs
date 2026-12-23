// SPDX-License-Identifier: AGPL-3.0-only
//! The queued `Put` copies whose grant names a node that is withheld (ADR 0021 sections 2.13.1,
//! Q3, and 2.16.1, item 1): the roles are split and the grant names the own class U node, which
//! never takes a `Put`. A grant like that counts as no grant where the route is chosen, and a
//! copy that was queued before the grant changed to it is settled here, so that it does not hold
//! the queue of the device behind it:
//!
//! - a control copy (an acknowledgement) ends as `Failed(Unreachable)`, and the contact's copy of
//!   the text it acknowledged ends not acknowledged, as when no node can take it;
//! - a text copy goes once through the intro queue: the text is read from its history row and
//!   sealed again for the intro node of the card, the new copy replacing the `Put` copy under the
//!   same message id.

use pigeon_core::outbox::{
    attempt::Attempt as CopyAttempt, inbox_read::OwnMailboxes, state::DropReason, state::Trigger,
};
use pigeon_crypto::{
    account::AccountId, identity_records::device_list::RemoteDevice,
    session::record::SessionRecordAddress,
};
use pigeon_proto::identity_records::NetworkId;
use pigeon_store::outbox::{QueuedCopy, Route};

use super::{CardNodes, Content, Delivery, Target, routes::CopyTrail};
use crate::{
    error::SdkError,
    messenger::{Messenger, Receiver},
    port::{DirectoryConnector, NodeConnector},
};

/// What settling the head copy of a queue came to.
pub(super) enum Settled {
    /// The copy is not a withheld `Put` copy: the flush sends it as it is.
    NotWithheld,
    /// The copy ended, or an intro copy took its place and a node took that: the next copy is
    /// the head.
    Gone {
        /// Whether a node took the text (through the intro queue).
        sent: bool,
    },
    /// The copy stays queued: the intro queue did not take the text now.
    Waits,
}

impl<'profile, C: NodeConnector + DirectoryConnector> Messenger<'profile, C> {
    /// Whether `copy` is a `Put` copy of `network` whose grant is withheld.
    fn withheld_put_copy(
        &self,
        inbox: &Receiver<'profile, C::Own, C::Outbound>,
        device: &RemoteDevice,
        network: &NetworkId,
        copy: &QueuedCopy,
    ) -> Result<bool, SdkError> {
        if !matches!(copy.route(), Route::Mailbox { network: bound } if bound.as_slice() == network.as_bytes())
        {
            return Ok(false);
        }
        Ok(self
            .profile
            .held_grant(device, network)?
            .is_some_and(|grant| Self::put_withheld(inbox, &grant)))
    }

    /// Ends the withheld control copies at the head of the queue of `device`, before the room
    /// check of a send: they would fill the room a text needs and hold the copies behind them.
    /// The flush settles the other copies it meets.
    pub(super) fn end_withheld_controls(
        &self,
        inbox: &Receiver<'profile, C::Own, C::Outbound>,
        device: &RemoteDevice,
        network: &NetworkId,
        mailboxes: &OwnMailboxes,
    ) -> Result<(), SdkError> {
        let address = SessionRecordAddress::of(device)?;
        // One address holds at most `per_device` copies, so more ends than that mean a head that
        // did not leave the queue: stop instead of ending it for ever.
        for _ in 0..self.profile.outbox_settings().per_device() {
            let Some(copy) = self.profile.queue_head(&address, mailboxes)? else {
                break;
            };
            if !matches!(copy.attempt(), CopyAttempt::Control)
                || !self.withheld_put_copy(inbox, device, network, &copy)?
            {
                break;
            }
            self.profile
                .end_queued_copy(device, copy.id(), Trigger::CustodianRefused)?;
        }
        Ok(())
    }

    /// Settles the head `copy` of `device` when it is a withheld `Put` copy (module
    /// documentation).
    ///
    /// # Errors
    /// [`SdkError::OwnDeviceRemoved`] and the errors of the store the profile cannot read.
    pub(super) async fn settle_withheld(
        &self,
        inbox: &Receiver<'profile, C::Own, C::Outbound>,
        nodes: &CardNodes<'_>,
        device: &RemoteDevice,
        network: &NetworkId,
        peer: &AccountId,
        copy: &QueuedCopy,
    ) -> Result<Settled, SdkError> {
        if !self.withheld_put_copy(inbox, device, network, copy)? {
            return Ok(Settled::NotWithheld);
        }
        let attempt = copy.attempt();
        if matches!(attempt, CopyAttempt::Control) {
            self.profile
                .end_queued_copy(device, copy.id(), Trigger::CustodianRefused)?;
            return Ok(Settled::Gone { sent: false });
        }
        let Some(message) = self.profile.sent_message(peer, attempt.history_index())? else {
            self.profile.end_queued_copy(
                device,
                copy.id(),
                Trigger::Dropped(DropReason::HistoryGone),
            )?;
            return Ok(Settled::Gone { sent: false });
        };
        let sent_ms = message.time_ms();
        let text = message.into_text();
        let target = Target {
            peer,
            device_id: device.device_id(),
            network,
            content: Content::Reseal {
                text: text.as_slice(),
                id: *copy.id(),
                history_index: attempt.history_index(),
                sent_ms,
            },
        };
        // The copy of the intro route takes the place of this one, under the same id, in the
        // transaction that stores its seal: a seal that fails leaves the `Put` copy queued.
        let mut trail = CopyTrail::default();
        trail.enqueued(*copy.id());
        Ok(
            match self
                .intro_route(nodes, &target, device, Some(&mut trail))
                .await
            {
                Ok(Delivery::Intro) => Settled::Gone { sent: true },
                Ok(Delivery::Unreachable(_)) => Settled::Gone { sent: false },
                Err(SdkError::OwnDeviceRemoved) => return Err(SdkError::OwnDeviceRemoved),
                // The text stays queued: the intro queue did not take it now.
                Ok(Delivery::Put | Delivery::Queued | Delivery::Failed(_)) | Err(_) => {
                    Settled::Waits
                }
            },
        )
    }
}
