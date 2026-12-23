// SPDX-License-Identifier: AGPL-3.0-only
//! The commands on one held contact that touch the profile file only: the delete, the set, clear
//! and read of its local name, and the read of the username it was added by. Each is one call of
//! the profile in the owner thread, with no await, so none is cut short half way.

use pigeon_crypto::handle::name::HandleName;

use super::Session;
use crate::{
    handle::{LocalContactName, command::Reply, wire::Slot},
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

    /// Gives the contact `account` the local name `name`, or removes its local name when `name`
    /// is `None`.
    pub(super) fn set_contact_local_name(
        &mut self,
        account: Slot<AccountId>,
        name: Slot<Option<LocalContactName>>,
        reply: Reply<()>,
    ) {
        let account = account.into_inner();
        let account = account.as_crypto();
        reply.send_sdk(match name.into_inner() {
            Some(name) => self
                .profile
                .set_contact_local_name(account, &name.into_store()),
            None => self.profile.clear_contact_local_name(account),
        });
    }

    /// The local name of the contact `account`.
    pub(super) fn contact_local_name(
        &mut self,
        account: Slot<AccountId>,
        reply: Reply<Option<LocalContactName>>,
    ) {
        let account = account.into_inner();
        reply.send_sdk(
            self.profile
                .contact_local_name(account.as_crypto())
                .map(|name| name.map(LocalContactName::of_store)),
        );
    }

    /// The username the contact `account` was added by.
    pub(super) fn contact_username(
        &mut self,
        account: Slot<AccountId>,
        reply: Reply<Option<HandleName>>,
    ) {
        let account = account.into_inner();
        reply.send_sdk(self.profile.contact_username(account.as_crypto()));
    }
}
