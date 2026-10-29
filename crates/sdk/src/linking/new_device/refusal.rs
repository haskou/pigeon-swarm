// SPDX-License-Identifier: AGPL-3.0-only
//! The reply of kind "refused" (ADR 0025 section 2.8.4, "When the new device
//! sends it"): the local user says the safety numbers differ, the new device
//! tells the existing device once on the provisioning session, and wipes.
//!
//! The order of [`NewDeviceLinking::numbers_differ`] is the rule:
//!
//! 1. a cancel, the hard cap and the reply cut-off ([`REPLY_DEADLINE`]) are
//!    checked first: after any of them nothing is sealed, dialled or sent, only
//!    the wipe runs;
//! 2. the two bytes `01 02` are sealed on the temporary session (padded by the
//!    normal rule, built in a `SecretPayload`);
//! 3. the one `Put` goes to the mailbox of the existing device with the grant
//!    the provisioning carried for it (section 2.8.2). The connection to the
//!    node is opened first, which may take up to the transport's operation
//!    timeout (30 s, `transport.rs`), so the cut-off and the cancel are checked
//!    again after the dial, inside `put_reply`, right before the `Put` and with
//!    no await between that check and the call that starts it. A `Put` that
//!    starts in time runs up to the same timeout;
//! 4. the wipe runs whatever 1 to 3 did. It is not a step the `Put` can skip:
//!    the outcome of 1 to 3 is a value, and the wipe comes after it in the
//!    caller. The wipe waits for the `Put`, which is bounded by the transport's
//!    operation timeout for the dial and again for the request (30 s each,
//!    `transport.rs`), so the seed stays in memory for at most about a minute
//!    longer on a node that never answers. A refused reply that is lost only
//!    costs the existing device its own LV10 timeout (availability, R18).
//!
//! No fresh `DeviceList` is fetched (R3 guards a reply that hands over keys;
//! this one carries none, and a fetch would make the wipe depend on the
//! network). The session accepts the seal against the `DeviceList` the
//! provisioning itself carried, in which the existing device is active.

use super::{
    Held, NewDeviceLinking, NodeAddresses, ReplyContext, Stage, WipeReason,
    reply_step::{self, PutOutcome},
};
use crate::{
    linking::{
        LinkingError,
        reply::{ReplyBody, write_reply},
    },
    port::{LinkingConnector, NodeConnector},
};

/// What [`NewDeviceLinking::numbers_differ`] did. The linking is wiped in both
/// cases.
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

impl<C: LinkingConnector> NewDeviceLinking<C> {
    /// The local user says the safety numbers differ: the reply of kind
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
    pub async fn numbers_differ<K: NodeConnector>(
        &mut self,
        connector: &K,
        nodes: &NodeAddresses,
    ) -> Result<RefusalOutcome, LinkingError> {
        let stage = std::mem::replace(&mut self.stage, Stage::Over);
        let Stage::Accepted(mut held) = stage else {
            self.stage = stage;
            return Err(LinkingError::NewDeviceOutOfOrder);
        };
        let context = self.reply_context();
        let sent = context.refuse(&mut held, connector, nodes).await;
        self.stage = Stage::Accepted(held);
        let (outcome, reason) = match sent {
            Ok(()) => (RefusalOutcome::Sent, WipeReason::NumbersDiffer),
            Err(NotSent::CutOff(reason)) => {
                (RefusalOutcome::NotSent(NotSent::CutOff(reason)), reason)
            }
            Err(failure) => (RefusalOutcome::NotSent(failure), WipeReason::NumbersDiffer),
        };
        self.wipe(reason).await;
        Ok(outcome)
    }
}

impl ReplyContext {
    /// Steps 1 to 3 of the module documentation.
    async fn refuse<K: NodeConnector>(
        &self,
        held: &mut Held,
        connector: &K,
        nodes: &NodeAddresses,
    ) -> Result<(), NotSent> {
        if let Some(reason) = self.cut_off(held.accepted_at) {
            return Err(NotSent::CutOff(reason));
        }
        let payload = write_reply(&ReplyBody::Refused)
            .map_err(|error| NotSent::Failed(LinkingError::ReplyNotWritable(error)))?;
        let carried_list = held.provisioning.device_list().clone();
        let ciphertext = held
            .provisioning
            .seal_reply(&carried_list, &payload)
            .map_err(|error| NotSent::Failed(error.into()))?;
        let blob = reply_step::reply_envelope(held, ciphertext).map_err(NotSent::Failed)?;
        match self
            .put_reply(
                connector,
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
