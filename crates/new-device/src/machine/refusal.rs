// SPDX-License-Identifier: AGPL-3.0-only
//! The reply of kind "refused" (ADR 0025 section 2.8.4, "When the new device
//! sends it"): the local user says the account numbers differ, the new device
//! tells the existing device once on the provisioning session, and wipes.
//! The order of [`Machine::numbers_differ`] is the rule (section 2.8.9):
//! 1. a cancel, the hard cap and the reply cut-off
//!    ([`REPLY_DEADLINE`](crate::timers::REPLY_DEADLINE)) come first: after
//!    any of them nothing is sealed, dialled or sent, only the wipe runs;
//! 2. the two bytes `01 02` are sealed on the temporary session;
//! 3. the one `Put` goes to the mailbox of the existing device; the cut-off and
//!    the cancel are checked again after the dial, in
//!    [`ReplyContext::put_reply`], with no await before the `Put` starts;
//! 4. the wipe runs whatever 1 to 3 did and waits for the `Put` (30 s for the
//!    dial and 30 s for the request), so the seed stays in memory for about a
//!    minute longer at most. No fresh `DeviceList` is fetched: R3 guards a
//!    reply that hands over keys, and this one carries none.

use super::{Held, Machine, ReplyContext, Stage, WipeReason, reply_step::PutOutcome};
use crate::{
    draft::{NewDeviceDraft, NodeAddresses},
    error::LinkingError,
    invitation::InvitationPort,
    provisioning::{AcceptRounds, ProvisioningPort},
    reply::ReplyConnector,
};

/// What [`Machine::numbers_differ`] did. The linking is wiped in both cases.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RefusalOutcome {
    /// The reply of kind "refused" is in the existing device's mailbox.
    Sent,
    /// Nothing reached the existing device; it ends the linking at its own
    /// LV10 timeout.
    NotSent(NotSent),
}

/// Why the reply of kind "refused" did not leave.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NotSent {
    /// The cancel, the hard cap or the reply cut-off came first, so nothing
    /// was sent (the reason is [`WipeReason::Cancelled`],
    /// [`WipeReason::Deadline`] or [`WipeReason::ReplyTooLate`]).
    CutOff(WipeReason),
    /// The reply could not be sealed or put; the failure names the step. The
    /// reply is not sent a second time.
    Failed(LinkingError),
}

impl<I, A, X, P, D> Machine<I, A, X, P, D>
where
    I: InvitationPort,
    A: AcceptRounds<P>,
    D: NewDeviceDraft,
    P: Send + Sync,
{
    /// The local user says the account numbers differ: the reply of kind
    /// "refused" goes once to the existing device on the provisioning session,
    /// and then everything the device received and made is wiped, also when
    /// the reply could not be sent. See the module documentation for the order.
    ///
    /// Once called, the linking is over: a second call is refused and sends
    /// nothing.
    ///
    /// # Errors
    ///
    /// [`LinkingError::NewDeviceOutOfOrder`] when no provisioning is accepted
    /// (before the acceptance, after the reply of kind "confirmed" was sent, or
    /// after the linking ended); the linking is left as it was. Every failure
    /// after that is a [`RefusalOutcome::NotSent`], with the linking wiped.
    pub async fn numbers_differ<R, Dr>(
        &mut self,
        reply: &R,
        nodes: &NodeAddresses,
    ) -> Result<RefusalOutcome, LinkingError>
    where
        R: ReplyConnector<P>,
        Dr: ?Sized,
        X: ProvisioningPort<P, Dr>,
    {
        let stage = std::mem::replace(&mut self.stage, Stage::Over);
        let Stage::Accepted(mut held) = stage else {
            self.stage = stage;
            return Err(LinkingError::NewDeviceOutOfOrder);
        };
        let context = self.reply_context();
        let sent = context.refuse(&self.port, reply, &mut held, nodes).await;
        self.stage = Stage::Accepted(held);
        let (outcome, reason) = match sent {
            Ok(()) => (RefusalOutcome::Sent, WipeReason::NumbersDiffer),
            Err(NotSent::CutOff(reason)) => {
                (RefusalOutcome::NotSent(NotSent::CutOff(reason)), reason)
            }
            Err(failure) => (RefusalOutcome::NotSent(failure), WipeReason::NumbersDiffer),
        };
        self.wipe::<Dr>(reason).await;
        Ok(outcome)
    }
}

impl ReplyContext {
    /// Steps 1 to 3 of the module documentation.
    async fn refuse<P, D, X, Dr, R>(
        &self,
        port: &X,
        reply: &R,
        held: &mut Held<P, D>,
        nodes: &NodeAddresses,
    ) -> Result<(), NotSent>
    where
        P: Send + Sync,
        R: ReplyConnector<P>,
        Dr: ?Sized,
        X: ProvisioningPort<P, Dr>,
    {
        if let Some(reason) = self.cut_off(held.accepted_at) {
            return Err(NotSent::CutOff(reason));
        }
        let blob = port
            .seal_refused_reply(&mut held.provisioning, &held.temporary_identity_key)
            .map_err(NotSent::Failed)?;
        match self
            .put_reply(
                port,
                reply,
                &held.provisioning,
                held.accepted_at,
                &blob,
                nodes,
            )
            .await
            .map_err(NotSent::Failed)?
        {
            PutOutcome::Put => Ok(()),
            PutOutcome::CutOff(reason) => Err(NotSent::CutOff(reason)),
        }
    }
}
