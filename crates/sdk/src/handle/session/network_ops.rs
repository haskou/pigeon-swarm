// SPDX-License-Identifier: AGPL-3.0-only
//! The two commands on the use of one network. Each is one call that asks no node, in the owner
//! thread and with no await, so none is cut short half way.

use super::Session;
use crate::{
    NetworkId,
    handle::{command::Reply, wire::Slot},
    port::{DirectoryConnector, LinkingConnector, NodeConnector},
    profile::{NetworkUse, NetworkUseEnded},
};

impl<C> Session<'_, '_, C>
where
    C: NodeConnector + DirectoryConnector + LinkingConnector + 'static,
{
    /// Ends the use of `network` and closes its receiver, whose mailbox key goes with it.
    pub(super) fn end_network(
        &mut self,
        network: Slot<NetworkId>,
        even_if_a_revocation_waits: Slot<bool>,
        reply: Reply<NetworkUseEnded>,
    ) {
        let network = network.into_inner();
        let ended = self
            .messenger
            .end_network(&network, even_if_a_revocation_waits.into_inner());
        if ended.is_ok() {
            self.receivers.close_in(&network);
        }
        reply.send_sdk(ended);
    }

    /// Takes `network` back into use.
    pub(super) fn use_network_again(&mut self, network: Slot<NetworkId>, reply: Reply<NetworkUse>) {
        reply.send_sdk(self.messenger.use_network_again(&network.into_inner()));
    }
}
