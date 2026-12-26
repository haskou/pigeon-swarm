// SPDX-License-Identifier: AGPL-3.0-only
//! The display names whose signatures were checked since the account was opened, so that a second
//! read of the contact list does not check the same bytes again (ADR 0028 section 2.9).
//!
//! A signature check gives the same answer for the same bytes. An entry holds the exact bytes of
//! the contact record and of the held profile that a check passed for, and it answers only for
//! those: one changed byte in either, and every check runs again. A check that failed leaves no
//! entry. Nothing here is written to disk, no "checked" mark exists, and the records themselves are
//! read from the profile file, with their tags, at every read of the list.
//!
//! The memory belongs to the one thread that serves the reads of an open account and goes with it.
//! A read of the whole list replaces it, so it has no more entries than that list had contacts. It
//! holds signed public records and names, no key that is secret; it says who the contacts of the
//! user are, so it has no `Debug`, `Clone`, `Display` or `Serialize`.

use std::{collections::BTreeMap, sync::Arc};

use pigeon_crypto::account::AccountId;
use pigeon_store::contacts::{ContactBytes, SignedRecord};

/// A display name and the exact stored bytes that its signature checks passed for.
pub(super) struct CheckedName {
    contact: ContactBytes,
    profile: SignedRecord,
    display_name: String,
}

impl CheckedName {
    /// The name `display_name`, which the checks of `contact` and of `profile` gave.
    pub(super) const fn new(
        contact: ContactBytes,
        profile: SignedRecord,
        display_name: String,
    ) -> Self {
        Self {
            contact,
            profile,
            display_name,
        }
    }

    /// Whether the checks were made of exactly these two records.
    pub(super) fn is_of(&self, contact: &ContactBytes, profile: &SignedRecord) -> bool {
        self.contact == *contact && self.profile == *profile
    }

    /// The display name.
    pub(super) fn display_name(&self) -> &str {
        &self.display_name
    }
}

/// The checked names of the contacts of the last whole read of the list (see the module
/// documentation).
#[derive(Default)]
pub(crate) struct CheckedNames {
    by_account: BTreeMap<[u8; 32], Arc<CheckedName>>,
}

impl CheckedNames {
    /// No name was checked yet.
    pub(crate) const fn new() -> Self {
        Self {
            by_account: BTreeMap::new(),
        }
    }

    /// What is kept for `account`. The caller compares its bytes ([`CheckedName::is_of`]).
    pub(super) fn of(&self, account: &AccountId) -> Option<&Arc<CheckedName>> {
        self.by_account.get(account.as_bytes())
    }

    /// Keeps `checked` for `account`.
    pub(super) fn keep(&mut self, account: &AccountId, checked: Arc<CheckedName>) {
        self.by_account.insert(*account.as_bytes(), checked);
    }

    /// How many names are kept.
    #[cfg(test)]
    pub(crate) fn len(&self) -> usize {
        self.by_account.len()
    }
}
