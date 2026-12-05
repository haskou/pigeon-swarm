// SPDX-License-Identifier: AGPL-3.0-only
//! The command that reads the contact list: one run of store reads and signature checks on the
//! owner thread, with no await and no node, so it is never cut short half way.

use super::Session;
use crate::{
    handle::{
        ContactListCursor, ContactListPage, ContactListPageSize, HandleError, command::Reply,
        wire::Slot,
    },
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
}
