// SPDX-License-Identifier: AGPL-3.0-only
//! The commands that mark, retain or delete the local chat history: each is one call of the profile
//! in the owner thread, with no await, so it is never cut short half way.

use pigeon_core::history::retention::RetentionSetting;

use super::Session;
use crate::{
    handle::{MessagePlace, command::Reply, history::read_error, wire::Slot},
    identifiers::AccountId,
    port::{DirectoryConnector, LinkingConnector, NodeConnector},
};

impl<C> Session<'_, '_, C>
where
    C: NodeConnector + DirectoryConnector + LinkingConnector + 'static,
{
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
