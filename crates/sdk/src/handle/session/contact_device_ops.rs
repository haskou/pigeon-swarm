// SPDX-License-Identifier: AGPL-3.0-only
//! The commands of the lines about the devices of a contact: the list and the acknowledgement of
//! one. Each is one run in the owner thread with no await and no request, so it is never cut short
//! half way.

use super::Session;
use crate::{
    ContactDeviceChange, ContactDeviceChangeError,
    handle::{HandleError, command::Reply, wire::Slot},
    identifiers::AccountId,
    port::{DirectoryConnector, LinkingConnector, NodeConnector},
};

impl<C> Session<'_, '_, C>
where
    C: NodeConnector + DirectoryConnector + LinkingConnector + 'static,
{
    /// Gives the lines about the devices of one contact.
    pub(super) fn contact_device_changes(
        &mut self,
        account: Slot<AccountId>,
        reply: Reply<Vec<ContactDeviceChange>>,
    ) {
        reply.send_sdk(self.profile.contact_device_changes(account.into_inner()));
    }

    /// Ends one line that the user saw.
    pub(super) fn acknowledge_contact_device_change(
        &mut self,
        change: Slot<ContactDeviceChange>,
        reply: Reply<()>,
    ) {
        let ended = self
            .profile
            .acknowledge_contact_device_change(change.into_inner());
        reply.send(ended.map_err(|error| match error {
            ContactDeviceChangeError::Own(error) => HandleError::Sdk(error),
            refused @ ContactDeviceChangeError::OfAnotherHandle => {
                HandleError::ContactDeviceChange(refused)
            }
        }));
    }
}
