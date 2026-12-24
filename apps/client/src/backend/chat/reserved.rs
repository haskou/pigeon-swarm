// SPDX-License-Identifier: AGPL-3.0-only
//! The names that no account of another person may pass for: the reserved
//! usernames and the name of the app (ADR 0030).
//!
//! - The reserved usernames are those of the username configuration. It is made
//!   once, before a session starts. The library gets it, and the same one stays
//!   with the open account, so there is one list.
//! - The question takes the number of the account that chose the name, and no
//!   other one: whether a name imitates depends on no contact.
//! - Every name that another account chose is made by [`Reserved::chosen`], so
//!   it has its answer before any screen sees it.
//!
//! No answer says that an account is official.

use std::sync::Arc;

use pigeon_sdk::linking_code::CheckCode;
use pigeon_sdk::profile::username::{UsernameConfig, UsernameConfigError};
use pigeon_sdk::{AccountId, HandleLimits, NameKey};

use crate::port::chat::ContactName;

/// The name of the app.
const APP: &str = "pigeon swarm";

/// The open own account, and the names of its session that are reserved.
#[derive(Clone)]
pub(in crate::backend) struct Own {
    /// The account.
    pub id: AccountId,
    /// The reserved names its session runs with.
    pub reserved: Reserved,
}

/// The reserved names, as the username configuration of a session holds them.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(in crate::backend) struct Reserved(Arc<UsernameConfig>);

impl Reserved {
    /// The names of `usernames`.
    pub(super) fn of(usernames: UsernameConfig) -> Self {
        Self(Arc::new(usernames))
    }

    /// The names of the configuration that the client runs with.
    ///
    /// # Errors
    /// As [`UsernameConfig::standard`]. No session starts then.
    pub(in crate::backend) fn standard() -> Result<Self, UsernameConfigError> {
        UsernameConfig::standard().map(Self::of)
    }

    /// The limits of a session that runs with these names.
    pub(in crate::backend) fn limits(&self) -> HandleLimits {
        HandleLimits::default().with_usernames(self.0.as_ref().clone())
    }

    /// The name `text` that another person chose, whose account has the number
    /// `number`.
    pub(super) fn chosen(&self, text: &str, number: &CheckCode) -> ContactName {
        ContactName::of_another(text.to_owned(), self.imitated(text, number))
    }

    /// Whether `text`, which the account with the number `number` chose, reads
    /// like the app or like a reserved name.
    fn imitated(&self, text: &str, number: &CheckCode) -> bool {
        like_the_app(text, number) || self.0.imitates_reserved_name(text, number)
    }
}

/// Whether `text`, which the account with the number `number` chose, reads like
/// the name of the app.
fn like_the_app(text: &str, number: &CheckCode) -> bool {
    let key = |name| NameKey::of(name, std::slice::from_ref(number));
    let app = key(APP);
    let chosen = key(text);
    chosen
        .for_warning()
        .iter()
        .any(|text| app.for_warning().contains(text))
}

#[cfg(test)]
mod tests;
