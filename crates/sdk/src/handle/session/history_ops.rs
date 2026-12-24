// SPDX-License-Identifier: AGPL-3.0-only
//! The commands that read, mark, measure, retain or delete the local chat history: each is one call
//! of the profile in the owner thread, with no await, so it is never cut short half way.

use pigeon_core::history::retention::RetentionSetting;

use super::Session;
use crate::{
    handle::{
        ConversationListCursor, ConversationListPageSize, ConversationPage, HistoryCursor,
        HistoryPage, HistoryPageSize, MessagePlace, PreviewLength, command::Reply,
        history::read_error, wire::Slot,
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

    /// Reads the list of conversations and gives the page that `cursor` and `size` name, with the
    /// previews cut to `preview`, or refuses a cursor that was made at another order of the list.
    pub(super) fn conversations(
        &mut self,
        cursor: Slot<Option<ConversationListCursor>>,
        size: Slot<ConversationListPageSize>,
        preview: Slot<PreviewLength>,
        reply: Reply<ConversationPage>,
    ) {
        let (cursor, size, preview) =
            (cursor.into_inner(), size.into_inner(), preview.into_inner());
        let start = cursor.map_or(0, ConversationListCursor::position);
        let page = self
            .profile
            .conversation_list(start, size.rows())
            .map_err(read_error)
            .and_then(|list| {
                ConversationPage::of(list, (cursor, size, preview), &mut self.conversations)
            });
        reply.send(page);
    }

    /// Marks the conversation with `account` as read up to the message at `place`: the store alone,
    /// no port of the session is asked.
    pub(super) fn mark_conversation_read(
        &mut self,
        account: Slot<AccountId>,
        place: Slot<MessagePlace>,
        reply: Reply<()>,
    ) {
        let (account, place) = (account.into_inner(), place.into_inner());
        reply.send(
            self.profile
                .mark_history_read(account.as_crypto(), place.to_store())
                .map_err(read_error),
        );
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

    /// Stores the retention setting (`None`: off); a setting that turns retention on or lowers
    /// the count prunes at once, until the handle closes.
    pub(super) fn set_history_retention(
        &mut self,
        retention: Slot<Option<RetentionSetting>>,
        reply: Reply<()>,
    ) {
        reply.send(
            self.profile
                .write_history_retention(retention.into_inner(), &self.interrupts.shutdown)
                .map_err(read_error),
        );
    }

    /// Reads the retention setting.
    pub(super) fn history_retention(&mut self, reply: Reply<Option<RetentionSetting>>) {
        reply.send(self.profile.read_history_retention().map_err(read_error));
    }

    /// Deletes the conversation with `account`.
    pub(super) fn delete_conversation(&mut self, account: Slot<AccountId>, reply: Reply<()>) {
        let account = account.into_inner();
        reply.send(
            self.profile
                .delete_history_crypto(account.as_crypto())
                .map_err(read_error),
        );
    }
}
