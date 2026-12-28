// SPDX-License-Identifier: AGPL-3.0-only
//! The two calls of the handle on the use of one network: each queues the command of the same name.

use std::future::Future;

use super::{Handle, HandleError, command::Command, wire::Slot};
use crate::{
    NetworkId,
    profile::{NetworkUse, NetworkUseEnded},
};

impl Handle {
    /// Ends the use of `network` on this device, in one transaction that asks no node (ADR 0021
    /// section 2.6.2, "The end of the use of a network"). Any network can end, the public one and
    /// the last one too. The own mailbox of the network goes out of use, its unsent texts are
    /// deleted, and its kept texts and copies end with a reason of their own; no row of another
    /// network changes, except that the cap of finished records applies. Contacts, history,
    /// sessions and received grants stay. The receiver of the network is closed. A message it had
    /// opened and not handed out yet is in the history; one whose history row could not be written
    /// is lost here and is never acknowledged. Work in it that still waits for a node is refused
    /// with [`SdkError::NetworkNotInUse`].
    ///
    /// No node and no contact is told. The account still lists the network, contacts may go on
    /// writing to this device there, and the other devices of the account are not changed.
    /// [`Handle::use_network_again`] begins a new use; opening an inbox does not.
    ///
    /// # Errors
    /// The future gives [`HandleError::Sdk`] with [`SdkError::NetworkNotInUse`] when this device
    /// does not use the network, and with [`SdkError::RevocationWaits`] when the newest revocation
    /// of an own device has not reached the network, or that is not known: a removed device may
    /// still have access there, and publishing the device list with a node of the network finishes
    /// it. With `even_if_a_revocation_waits` the call goes on, the record of the revocation stays,
    /// and the answer says so. It gives the store error for a failure of the store. Nothing is
    /// changed in any of these cases.
    ///
    /// [`SdkError::NetworkNotInUse`]: crate::error::SdkError::NetworkNotInUse
    /// [`SdkError::RevocationWaits`]: crate::error::SdkError::RevocationWaits
    pub fn end_network(
        &self,
        network: &NetworkId,
        even_if_a_revocation_waits: bool,
    ) -> impl Future<Output = Result<NetworkUseEnded, HandleError>> + Send + use<> {
        self.call(|reply| Command::EndNetwork {
            network: Slot::new(network.clone()),
            even_if_a_revocation_waits: Slot::new(even_if_a_revocation_waits),
            reply,
        })
    }

    /// Uses `network` again after [`Handle::end_network`], in one transaction that asks no node.
    /// The same mailbox comes back one version higher with a new write key, and everybody who has
    /// to hold the new permission is written down. Nothing that the end took away comes back. The
    /// next [`Handle::publish_inbox`] registers the mailbox and tells them; what contacts wrote
    /// meanwhile is read then, as far as the node kept it and this device still holds the keys: the
    /// wipe of replaced prekeys (ADR 0014 section 2.6.1) does not wait for a network whose use
    /// ended, so a first message sealed to wiped ones does not open.
    ///
    /// # Errors
    /// The future gives [`HandleError::Sdk`] with [`SdkError::OwnDeviceRemoved`] on a device that
    /// was removed from its account, and with the store error for a failure of the store. Nothing
    /// is changed then.
    ///
    /// [`SdkError::OwnDeviceRemoved`]: crate::error::SdkError::OwnDeviceRemoved
    pub fn use_network_again(
        &self,
        network: &NetworkId,
    ) -> impl Future<Output = Result<NetworkUse, HandleError>> + Send + use<> {
        self.call(|reply| Command::UseNetworkAgain {
            network: Slot::new(network.clone()),
            reply,
        })
    }
}
