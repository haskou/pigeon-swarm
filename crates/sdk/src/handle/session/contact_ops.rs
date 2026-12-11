// SPDX-License-Identifier: AGPL-3.0-only
//! The command that deletes a contact: one call of the profile in the owner thread, with no
//! await, so it is never cut short half way.

use super::Session;
use crate::{
    handle::{command::Reply, wire::Slot},
    identifiers::AccountId,
    port::{DirectoryConnector, LinkingConnector, NodeConnector},
};

impl<C> Session<'_, '_, C>
where
    C: NodeConnector + DirectoryConnector + LinkingConnector + 'static,
{
    /// Deletes the contact `account` and writes its tombstone.
    pub(super) fn delete_contact(&mut self, account: Slot<AccountId>, reply: Reply<()>) {
        let account = account.into_inner();
        reply.send_sdk(self.profile.delete_contact(account.as_crypto()));
    }
}
