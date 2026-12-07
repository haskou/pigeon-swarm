// SPDX-License-Identifier: AGPL-3.0-only
//! What the history holds against its bounds, in charged bytes: the answer of the handle command
//! `history_usage`. Public data: the reply names no account and no message.

use pigeon_crypto::account::AccountId;
use pigeon_store::{error::StoreError, history};

use crate::profile::Profile;

/// The charged bytes of one conversation and of the whole history, and the two bounds they are
/// held to. A row is charged its stored value plus a fixed overhead, so a bound counts the cost
/// of checking the history when the profile opens, never only the text (ADR 0028 section 2.10).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HistoryUsage {
    conversation_charged: u64,
    profile_charged: u64,
    conversation_bound: u64,
    profile_bound: u64,
}

impl HistoryUsage {
    /// The charged bytes of the conversation that was asked for.
    #[must_use]
    pub const fn conversation_charged(&self) -> u64 {
        self.conversation_charged
    }

    /// The charged bytes of every conversation together.
    #[must_use]
    pub const fn profile_charged(&self) -> u64 {
        self.profile_charged
    }

    /// The most charged bytes one conversation may hold.
    #[must_use]
    pub const fn conversation_bound(&self) -> u64 {
        self.conversation_bound
    }

    /// The most charged bytes the whole history may hold.
    #[must_use]
    pub const fn profile_bound(&self) -> u64 {
        self.profile_bound
    }
}

impl Profile {
    /// The usage of the conversation with `account` and of the whole history, with the bounds of
    /// this profile. Reads only; a conversation with no row holds 0 bytes.
    ///
    /// # Errors
    /// The errors of [`history::usage`].
    pub(crate) fn history_usage(&self, account: &AccountId) -> Result<HistoryUsage, StoreError> {
        let held = history::usage(&self.database, account)?;
        let settings = self.history_settings();
        Ok(HistoryUsage {
            conversation_charged: held.conversation.charged(),
            profile_charged: held.profile.charged(),
            conversation_bound: settings.conversation_bytes(),
            profile_bound: settings.profile_bytes(),
        })
    }
}
