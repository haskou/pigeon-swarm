// SPDX-License-Identifier: AGPL-3.0-only
//! The reply of kind "refused" (ADR 0025 section 2.8.4, "When the new device
//! sends it"): the local user says the account numbers differ, the new device
//! tells the existing device once on the provisioning session, and wipes.
//!
//! The order of the steps (cut-offs first, seal, one `Put` after a second
//! cut-off check, wipe whatever happened) is `pigeon_new_device::Machine::
//! numbers_differ`. This module holds the outcome types, which carry the SDK's
//! [`LinkingError`], and the method that opens the node connection through
//! [`SdkReply`](super::ports::SdkReply).

use super::{
    NewDeviceLinking, NodeAddresses, WipeReason,
    ports::{SdkReply, outcome, sdk_error},
};
use crate::{
    linking::LinkingError,
    port::{LinkingConnector, NodeConnector},
};

/// What [`NewDeviceLinking::numbers_differ`] did. The linking is wiped in both
/// cases.
#[derive(Debug, Clone, PartialEq, Eq)]
#[expect(
    clippy::exhaustive_enums,
    reason = "a refusal is either sent or not sent: the two ends of the refusal"
)]
pub enum RefusalOutcome {
    /// The reply of kind "refused" is in the existing device's mailbox.
    Sent,
    /// Nothing reached the existing device; it ends the linking at its own
    /// LV10 timeout.
    NotSent(NotSent),
}

/// Why the reply of kind "refused" did not leave.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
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
    /// The local user says the account numbers differ: the reply of kind
    /// "refused" goes once to the existing device on the provisioning session,
    /// and then everything the device received and made is wiped, also when
    /// the reply could not be sent. The steps and their order are those of
    /// `pigeon_new_device::Machine::numbers_differ`.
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
        self.machine
            .numbers_differ(&SdkReply::new(connector), nodes)
            .await
            .map(outcome::refusal_outcome)
            .map_err(sdk_error)
    }
}
