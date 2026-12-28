// SPDX-License-Identifier: AGPL-3.0-only
//! The commands that write the trust of a contact: each calls the one method of the
//! [`Profile`](crate::Profile) it stands for, with the account of this device, which never leaves
//! the thread. None asks a node, so none can be cut short.

use super::Session;
use crate::{
    handle::{TypedSafetyNumber, command::Reply, trust_calls::own_account, wire::Slot},
    identifiers::AccountId,
    port::{DirectoryConnector, LinkingConnector, NodeConnector},
};

impl<C> Session<'_, '_, C>
where
    C: NodeConnector + DirectoryConnector + LinkingConnector + 'static,
{
    pub(super) fn verify(
        &mut self,
        peer: Slot<AccountId>,
        typed: Slot<TypedSafetyNumber>,
        reply: Reply<()>,
    ) {
        let (peer, typed) = (peer.into_inner(), typed.into_inner());
        let verified = own_account(self.profile)
            .and_then(|own| self.profile.verify_contact(&own, &peer, typed.as_str()));
        reply.send_trust(verified);
    }

    pub(super) fn reconfirm(
        &mut self,
        peer: Slot<AccountId>,
        typed: Slot<TypedSafetyNumber>,
        reply: Reply<()>,
    ) {
        let (peer, typed) = (peer.into_inner(), typed.into_inner());
        let reconfirmed = own_account(self.profile)
            .and_then(|own| self.profile.reconfirm_contact(&own, &peer, typed.as_str()));
        reply.send_trust(reconfirmed);
    }
}
