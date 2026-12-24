// SPDX-License-Identifier: AGPL-3.0-only
//! The names this device knows, each with the texts that say which other names
//! look equal to it.
//!
//! The account library makes the texts; the backend asks it and the model
//! compares them. A text is made from a name, and not from an account: it is
//! never drawn, stored or logged, and no account is found by it. Every name
//! stands under its account.

use std::fmt;
use std::sync::Arc;

use super::{AccountKey, ContactName};
use crate::port::first_run::AccountNumber;

/// The texts of one shown name, at the two lengths that are compared. Only a
/// backend (and a test double) makes them. `Debug` prints how many there are.
#[derive(Clone, PartialEq, Eq)]
pub struct NameTexts {
    /// The short texts.
    mark: Arc<[String]>,
    /// The long texts.
    warning: Arc<[String]>,
}

impl NameTexts {
    /// The short texts `mark` and the long texts `warning` of one name.
    pub(crate) fn new(mark: &[String], warning: &[String]) -> Self {
        Self {
            mark: mark.into(),
            warning: warning.into(),
        }
    }

    /// The texts for the quiet mark: two names that share one can be drawn
    /// alike in a list.
    #[must_use]
    pub fn for_mark(&self) -> &[String] {
        &self.mark
    }

    /// The texts for a warning: two names that share one look equal over a
    /// longer part.
    #[must_use]
    pub fn for_warning(&self) -> &[String] {
        &self.warning
    }
}

impl fmt::Debug for NameTexts {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("NameTexts")
            .field("mark", &self.mark.len())
            .field("warning", &self.warning.len())
            .finish()
    }
}

/// One account with the name it is shown by.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NamedAccount {
    /// The account.
    pub account: AccountKey,
    /// Its account number.
    pub number: AccountNumber,
    /// The name it is shown by.
    pub shown: ContactName,
    /// The texts of that name.
    pub texts: NameTexts,
    /// The texts of the name a contact chose, when `shown` is its alias.
    pub chosen: Option<NameTexts>,
}

/// Every name this device compares, as of one moment. All its texts were made
/// with the same account numbers, so they can be compared with one another, and
/// with those of an answer with the same `numbers`.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct KnownNames {
    /// Counts the changes: of two, the one with the higher number is newer.
    pub version: u64,
    /// Whether the names of all contacts were read. If not, no name can be
    /// called the only one of its kind.
    pub whole: bool,
    /// Counts the changes of the account numbers that the texts are made with.
    /// Texts of two counts cannot be compared.
    pub numbers: u64,
    /// The contacts, all of them and not those of the pages read.
    pub contacts: Vec<NamedAccount>,
    /// The own account, when it has a name.
    pub own: Option<NamedAccount>,
    /// The message requests whose sender chose a name.
    pub requests: Vec<NamedAccount>,
    /// The accounts the last search found.
    pub found: Vec<NamedAccount>,
}
