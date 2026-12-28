// SPDX-License-Identifier: AGPL-3.0-only
//! Tells the owned handle that a contact may have another name to show (ADR 0028 section 2.9).
//!
//! Every write that can change the name of a contact tells it after its commit: an account that
//! becomes a contact, a deleted contact, the name the user gives, a newer held profile, and a
//! contact record with other bytes (other keys end the check of the held profile). It names the
//! account and not the name, and an account that is told may show the name it had.

use pigeon_crypto::account::AccountId;
use tokio::sync::broadcast;

use crate::{identifiers::AccountId as SdkAccountId, profile::Profile};

/// The changes a reader may leave unread. It bounds the memory only: a reader that falls behind
/// is told to read every name again, so it misses nothing.
const UNREAD_NAME_CHANGES: usize = 64;

/// The sending end the profile keeps.
pub(in crate::profile) struct NameChanges(broadcast::Sender<SdkAccountId>);

impl NameChanges {
    /// An end that nobody listens to yet.
    pub(in crate::profile) fn new() -> Self {
        Self(broadcast::Sender::new(UNREAD_NAME_CHANGES))
    }

    /// Tells every reader that the name of `account` may have changed. Called after the commit
    /// only, so a reader that reads the profile then finds the change.
    pub(in crate::profile) fn tell(&self, account: &AccountId) {
        // An error says that nobody listens.
        let _ = self.0.send(SdkAccountId::from_crypto(*account));
    }
}

impl Profile {
    /// A reader of the accounts whose names may have changed, from now on: the owned handle takes
    /// it once. It ends when the profile is dropped.
    pub(crate) fn contact_name_changes(&self) -> broadcast::Receiver<SdkAccountId> {
        self.name_changes.0.subscribe()
    }
}
