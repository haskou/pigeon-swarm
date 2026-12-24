// SPDX-License-Identifier: AGPL-3.0-only
//! The queued `Put` copies whose grant is withheld ([`Receiver::withholds_put_with`]): it names the
//! own class U node of split roles, which never takes a `Put` (ADR 0021 sections 2.13.1, Q3, and
//! 2.16.1, item 1), or it was refused in this open (section 2.6.2, rule 11). A grant like that
//! counts as no grant where the route is chosen, and a copy that was queued before is settled
//! here, so that it does not hold the queue of the device behind it:
//!
//! - a control copy (an acknowledgement) ends as `Failed(Unreachable)`, and the contact's copy of
//!   the text it acknowledged ends not acknowledged, as when no node can take it;
//! - a text copy goes once through the intro queue: the text is read from its history row and
//!   sealed again for the intro node of the card, the new copy replacing the `Put` copy under the
//!   same message id.

use pigeon_core::outbox::{
    attempt::Attempt as CopyAttempt, inbox_read::OwnMailboxes, state::Trigger,
};
use pigeon_crypto::{
    identity_records::device_list::RemoteDevice, session::record::SessionRecordAddress,
};
use pigeon_proto::identity_records::NetworkId;
use pigeon_store::outbox::{QueuedCopy, Route};

use super::{CardNodes, Delivery, outbox::CopyEnd, routes::CopyTrail};
use crate::{
    error::SdkError,
    messenger::{Messenger, Receiver},
    port::{DirectoryConnector, NodeConnector},
};

/// What settling the head copy of a queue came to.
pub(super) enum Settled {
    /// The copy is not a withheld `Put` copy: the flush sends it as it is.
    NotWithheld,
    /// The copy left the queue: the next copy is the head.
    Gone(CopyEnd),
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
        copy: &QueuedCopy,
    ) -> Result<Settled, SdkError> {
        if !self.withheld_put_copy(inbox, device, network, copy)? {
            return Ok(Settled::NotWithheld);
        }
        if matches!(copy.attempt(), CopyAttempt::Control) {
            self.profile
                .end_queued_copy(device, copy.id(), Trigger::CustodianRefused)?;
            return Ok(Settled::Gone(CopyEnd::Failed));
        }
        let Some(text) = self.text_of_copy(device, copy)? else {
            return Ok(Settled::Gone(CopyEnd::Dropped));
        };
        let target = text.target(device, network);
        // The copy of the intro route takes the place of this one, under the same id, in the
        // transaction that stores its seal: a seal that fails leaves the `Put` copy queued.
        let mut trail = CopyTrail::default();
        trail.enqueued(*copy.id());
        Ok(
            match self
                .intro_route(nodes, &target, device, Some(&mut trail))
                .await
            {
                Ok(Delivery::Intro) => Settled::Gone(CopyEnd::TakenByIntro),
                Ok(Delivery::Unreachable(_)) => Settled::Gone(CopyEnd::Failed),
                Err(SdkError::OwnDeviceRemoved) => return Err(SdkError::OwnDeviceRemoved),
                // The text stays queued: the intro queue did not take it now.
                Ok(Delivery::Put | Delivery::Queued | Delivery::Failed(_)) | Err(_) => {
                    Settled::Waits
                }
            },
        )
    }
}
