// SPDX-License-Identifier: AGPL-3.0-only
//! What the Account page of the settings shows of the account number and of the
//! own username.
//!
//! Neither is read from the port here: the number is the one the first run gave
//! the shell when the account opened, and the username is the one the account
//! library holds for the person ([`Me`]). The page also reads and changes the
//! own profile (`profile`), and it leads to the page that changes the username
//! (`username`). A username is text that a person chose, and the screen draws
//! it as a text node only.

use crate::port::chat::{Findable, Me};
use crate::port::username::{OwnName, Standing};

/// The own username and who can find the person by it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum OwnUsername {
    /// The account is not open yet, so nothing is known of a username.
    Unknown,
    /// The library knows no username of the account.
    NotPublished,
    /// The library knows a username, and says who can find the person by it.
    Named(OwnName),
}

/// The own username of `me`, or what is known of it while `me` is not read.
#[must_use]
pub fn own_username(me: Option<&Me>) -> OwnUsername {
    match me {
        None => OwnUsername::Unknown,
        Some(me) => me
            .username
            .clone()
            .map_or(OwnUsername::NotPublished, OwnUsername::Named),
    }
}

/// Whether the home can say that no username is published. A withdrawal the
/// node has not confirmed is not one yet: the node can still have the name.
#[must_use]
pub fn none_published(me: &Me) -> bool {
    me.username.as_ref().is_none_or(|held| {
        held.findable == Findable::NotPublished && held.standing != Standing::Waiting
    })
}
