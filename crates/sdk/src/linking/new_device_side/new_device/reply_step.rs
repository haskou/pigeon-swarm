// SPDX-License-Identifier: AGPL-3.0-only
//! The reply of the new device (ADR 0025 section 2.8.4, "The reply", after the
//! checks R3 of ADR 0011 section 2.6 and the order N7 of section 2.8.3).
//!
//! The order of the steps is the rule and lives in
//! `pigeon_new_device::Machine::send_reply`: a cancel, the hard cap and the
//! reply cut-off first; the local confirmation of the account number; R3 (the
//! fresh `DeviceList`, made into a token by
//! [`SdkProvisioning`](super::ports::SdkProvisioning) alone); the keys of the
//! device and its mailboxes; the seal on the temporary session; and the one
//! `Put` after a last cut-off check. This module is the SDK's entry point: it
//! hands the machine the SDK's implementations of the reply and directory ports
//! and the production retry schedule.

use super::{
    DeviceDrafter, NewDeviceLinking, NodeAddresses, ReplyOutcome,
    ports::{SdkDirectory, SdkReply, sdk_error},
};
use crate::{
    linking::LinkingError,
    port::{DirectoryConnector, LinkingConnector, NodeConnector},
    registration::retry::RetrySchedule,
};

impl<C: LinkingConnector> NewDeviceLinking<C> {
    /// Sends the one reply. See the module documentation for the order.
    ///
    /// A failure that can be retried (a node that does not answer, no usable
    /// `DeviceList` yet) leaves the linking accepted, with the sealed reply kept
    /// once it exists, so calling again sends the same message.
    ///
    /// # Errors
    ///
    /// [`LinkingError::NewDeviceOutOfOrder`] when no provisioning is accepted
    /// or the reply was sent; [`LinkingError::NotConfirmed`] before the local
    /// confirmation; [`LinkingError::NewDeviceKeys`],
    /// [`LinkingError::MailboxRegistrationRefused`],
    /// [`LinkingError::DeviceListUnavailable`],
    /// [`LinkingError::NoGrantForTheInitiator`], [`LinkingError::Transport`]
    /// and the reply errors for the step that failed.
    pub async fn send_reply<K>(
        &mut self,
        connector: &K,
        drafter: &dyn DeviceDrafter,
        nodes: &NodeAddresses,
    ) -> Result<ReplyOutcome, LinkingError>
    where
        K: NodeConnector + DirectoryConnector,
    {
        self.machine
            .send_reply(
                &SdkReply::new(connector),
                &SdkDirectory::new(connector, self.timer.as_ref()),
                drafter,
                nodes,
                RetrySchedule::PRODUCTION,
            )
            .await
            .map_err(sdk_error)
    }
}
