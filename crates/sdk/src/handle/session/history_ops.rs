// SPDX-License-Identifier: AGPL-3.0-only
//! The commands that read, measure or delete the local chat history: each is one call of the profile in the
//! owner thread, with no await, so it is never cut short half way.

use super::Session;
use crate::{
    handle::{
        HistoryCursor, HistoryPage, HistoryPageSize, command::Reply, history::read_error,
        wire::Slot,
    },
    identifiers::AccountId,
    port::{DirectoryConnector, LinkingConnector, NodeConnector},
    profile::HistoryUsage,
};

impl<C> Session<'_, '_, C>
where
    C: NodeConnector + DirectoryConnector + LinkingConnector + 'static,
{
    /// Reads one page of the conversation with `account`.
    pub(super) fn history_page(
        &mut self,
        account: Slot<AccountId>,
        cursor: Slot<Option<HistoryCursor>>,
        size: Slot<HistoryPageSize>,
        reply: Reply<HistoryPage>,
    ) {
        let (account, cursor, size) =
            (account.into_inner(), cursor.into_inner(), size.into_inner());
        let page = self
            .profile
            .history_page(
                account.as_crypto(),
                cursor.map(HistoryCursor::to_store),
                size.rows(),
            )
            .map(HistoryPage::of)
            .map_err(read_error);
        reply.send(page);
    }

    /// Reads what the conversation with `account` and the whole history hold against their
    /// bounds.
    pub(super) fn history_usage(&mut self, account: Slot<AccountId>, reply: Reply<HistoryUsage>) {
        let account = account.into_inner();
        reply.send(
            self.profile
                .history_usage(account.as_crypto())
                .map_err(read_error),
        );
    }

    /// Deletes the conversation with `account`.
    pub(super) fn delete_conversation(&mut self, account: Slot<AccountId>, reply: Reply<()>) {
        let account = account.into_inner();
        reply.send(
            self.profile
                .delete_history(account.as_crypto())
                .map_err(read_error),
        );
    }
}
