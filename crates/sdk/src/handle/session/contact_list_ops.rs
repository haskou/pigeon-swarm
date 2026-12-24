// SPDX-License-Identifier: AGPL-3.0-only
//! The commands that read the contact list, by the page or whole, and the row of one contact: each
//! is one run of store reads and signature checks on the owner thread, with no await and no node, so
//! it is never cut short half way.

use super::Session;
use crate::{
    handle::{
        ContactListCursor, ContactListPage, ContactListPageSize, ContactNames, ContactRow,
        HandleError, command::Reply, wire::Slot,
    },
    identifiers::AccountId,
    port::{DirectoryConnector, LinkingConnector, NodeConnector},
};

impl<C> Session<'_, '_, C>
where
    C: NodeConnector + DirectoryConnector + LinkingConnector + 'static,
{
    /// Reads the contacts the user accepted and gives the page of them that `cursor` and `size`
    /// name, or refuses a cursor that was made at another order of the list.
    pub(super) fn contact_list(
        &mut self,
        cursor: Slot<Option<ContactListCursor>>,
        size: Slot<ContactListPageSize>,
        reply: Reply<ContactListPage>,
    ) {
        let (cursor, size) = (cursor.into_inner(), size.into_inner());
        let page = self
            .messenger
            .listed_contacts()
            .map_err(HandleError::Sdk)
            .and_then(|listing| ContactListPage::of(listing, cursor, size, &mut self.contact_list));
        reply.send(page);
    }

    /// Reads every contact the user accepted, with its names.
    pub(super) fn contact_names(&mut self, reply: Reply<ContactNames>) {
        reply.send_sdk(self.messenger.listed_contacts().map(ContactNames::of));
    }

    /// Reads the row of the contact `account`, or `None` for an account that is no contact.
    pub(super) fn contact_row(
        &mut self,
        account: Slot<AccountId>,
        reply: Reply<Option<ContactRow>>,
    ) {
        let account = account.into_inner();
        reply.send_sdk(
            self.messenger
                .listed_contact(account.as_crypto())
                .map(|listed| listed.map(ContactRow::of)),
        );
    }
}
