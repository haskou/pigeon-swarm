// SPDX-License-Identifier: AGPL-3.0-only
//! The conversation list of the profile: one read of the history inside one transaction, so the
//! order and the rows of a page come from one state of the profile (ADR 0028 section 2.10,
//! "Conversation list").

use pigeon_store::{
    error::StoreError,
    history::{self, ConversationList},
};

use crate::profile::Profile;

impl Profile {
    /// The order of the conversations, newest first, and the rows of the page that starts at
    /// position `start` and holds at most `size`; the open message requests are not in it.
    ///
    /// # Errors
    /// The errors of [`history::conversations_in`].
    pub(crate) fn conversation_list(
        &self,
        start: usize,
        size: usize,
    ) -> Result<ConversationList, StoreError> {
        self.transact_with::<_, StoreError>(|transaction| {
            history::conversations_in(transaction, start, size)
        })
    }
}
