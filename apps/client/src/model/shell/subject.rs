// SPDX-License-Identifier: AGPL-3.0-only
//! The contact a question is about, as it was shown when the question opened.
//!
//! The name of a contact can change at any time, also while the person reads
//! the question. The dialog keeps the name and the account number it opened
//! with, so they are what the person decided about; the call goes to the
//! account. The trust in its keys is not kept here: a change of it must show at
//! once, so the dialog reads it from the row.

use crate::port::chat::{AccountKey, ContactLine, ContactName};
use crate::port::first_run::AccountNumber;

/// The contact of an open question.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Subject {
    /// The account: what the call acts on.
    pub account: AccountKey,
    /// The name it was shown by when the question opened.
    pub name: ContactName,
    /// Its account number.
    pub number: AccountNumber,
}

impl Subject {
    /// The contact of `row`, as it is shown now.
    #[must_use]
    pub fn of(row: &ContactLine) -> Self {
        Self {
            account: row.account,
            name: row.name.clone(),
            number: row.number.clone(),
        }
    }
}
