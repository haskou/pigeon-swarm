// SPDX-License-Identifier: AGPL-3.0-only
//! The command that ends a line about the devices of a contact: one run in the owner thread with no
//! await and no request, so it is never cut short half way.

use super::Session;
use crate::{
    ContactDeviceChange, ContactDeviceChangeError,
    handle::{HandleError, command::Reply, wire::Slot},
    port::{DirectoryConnector, LinkingConnector, NodeConnector},
};

impl<C> Session<'_, '_, C>
where
    C: NodeConnector + DirectoryConnector + LinkingConnector + 'static,
{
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
