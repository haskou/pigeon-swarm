// SPDX-License-Identifier: AGPL-3.0-only
//! The Account page of the settings: the account number and the own username
//! with its state of publication.
//!
//! The page is read-only and asks the port for nothing. The number is the one
//! the first run gave the shell when the account opened, and the username is
//! the one the account library reported for the person ([`Me`]). A username is
//! text that a person chose, and the screen draws it as a text node only.

use crate::port::chat::{Findable, Me};

/// The own username and who can find the person by it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum OwnUsername {
    /// The account is not open yet, so nothing is known of a username.
    Unknown,
    /// The library knows no username of the account.
    NotPublished,
    /// The library knows a username, and says who can find the person by it.
    Named {
        /// The username, without the end that makes it unique.
        name: String,
        /// Who can find the person by it.
        findable: Findable,
    },
}

/// The own username of `me`, or what is known of it while `me` is not read.
#[must_use]
pub fn own_username(me: Option<&Me>) -> OwnUsername {
    match me {
        None => OwnUsername::Unknown,
        Some(Me { username: None, .. }) => OwnUsername::NotPublished,
        Some(Me {
            username: Some(name),
            findable,
            ..
        }) => OwnUsername::Named {
            name: name.clone(),
            findable: *findable,
        },
    }
}
