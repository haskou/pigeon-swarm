// SPDX-License-Identifier: AGPL-3.0-only
//! The two reads of the unsent texts, from the profile with no await. Their store and their
//! deletion are no commands (module `unsent` of the handle).

use super::Session;
use crate::{
    handle::{
        command::Reply,
        unsent::{AccountsWithUnsent, UnsentTextList},
        wire::Slot,
    },
    identifiers::AccountId,
    port::{DirectoryConnector, LinkingConnector, NodeConnector},
};

impl<C> Session<'_, '_, C>
where
    C: NodeConnector + DirectoryConnector + LinkingConnector + 'static,
{
    /// Reads the unsent texts of `account`.
    pub(super) fn unsent_texts(&mut self, account: Slot<AccountId>, reply: Reply<UnsentTextList>) {
        let account = account.into_inner();
        let read = self.profile.unsent_texts(account.as_crypto());
        reply.send_sdk(read.map(UnsentTextList::of));
    }

    /// Reads the accounts that have an unsent text.
    pub(super) fn accounts_with_unsent(&mut self, reply: Reply<AccountsWithUnsent>) {
        reply.send_sdk(
            self.profile
                .accounts_with_unsent()
                .map(AccountsWithUnsent::of),
        );
    }
}
