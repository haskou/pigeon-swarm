// SPDX-License-Identifier: AGPL-3.0-only
//! The command that lists the devices of the own account: one read of the profile in the owner
//! thread, with no await, so it is never cut short half way.

use super::Session;
use crate::{
    OwnDeviceRow,
    handle::command::Reply,
    port::{DirectoryConnector, LinkingConnector, NodeConnector},
};

impl<C> Session<'_, '_, C>
where
    C: NodeConnector + DirectoryConnector + LinkingConnector + 'static,
{
    /// Gives the rows that the profile builds from its held own list and its observed set.
    pub(super) fn own_devices(&mut self, reply: Reply<Vec<OwnDeviceRow>>) {
        reply.send_sdk(self.profile.own_device_rows());
    }
}
