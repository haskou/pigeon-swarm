// SPDX-License-Identifier: AGPL-3.0-only
//! The rules of a new password, and what a change of the password of the open
//! account answers.
//!
//! The rules are those of the account library and of nobody else. The submit
//! handler asks [`PasswordRules`] before it hands a new password on, and the
//! library judges it again when the password is set: that answer decides.
//!
//! There are three ends, and the difference between the last two decides which
//! password the person tries at the next unlock. A fault with the words "nothing
//! was changed" is one that the account library names as such; an error that this
//! client does not know, and a call with no answer, is never one of them.

use super::first_run::{CharacterPlace, ProtectRefusal, UnlockFault};
use crate::secret::SecretText;

/// The rule that a new password breaks, as the account library names it. It
/// holds no character of the password and no length.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BrokenRule {
    /// The password has fewer characters than a new password needs.
    TooShort,
    /// The password has a character a new password cannot hold, at this place.
    Character(CharacterPlace),
    /// The password breaks another rule of the account library (it is too long,
    /// or the library does not say which).
    Refused,
}

impl BrokenRule {
    /// The refusal the backend gives for the same rule once it was handed the
    /// password: both have the same words.
    #[must_use]
    pub const fn refusal(self) -> ProtectRefusal {
        match self {
            Self::TooShort => ProtectRefusal::PasswordTooShort,
            Self::Character(place) => ProtectRefusal::PasswordCharacter(place),
            Self::Refused => ProtectRefusal::PasswordRefused,
        }
    }
}

/// The rules of a new password, for the submit handler of the two forms that
/// take one.
pub trait PasswordRules {
    /// The rule of the account library that `new` breaks. It answers at once:
    /// nothing is read, written or kept, and every copy is wiped. `None` also
    /// for an answer that names no rule: the backend judges the password again
    /// when it is set.
    fn broken_rule(&self, new: &SecretText) -> Option<BrokenRule>;
}

/// A change that was not refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PasswordChanged {
    /// The new password opens the account, and the old one does not.
    Confirmed,
    /// The new password may be in place: exactly one of the two opens the
    /// account.
    NotConfirmed,
}

/// Why a change was not made, or is not known.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ChangeFault {
    /// The current password did not open the key file, or the key file could not
    /// be opened at all. Nothing was changed.
    Current(UnlockFault),
    /// The new password breaks a rule. Nothing was changed.
    New(ProtectRefusal),
    /// Nothing was changed, for a cause with no words of its own.
    NotChanged,
    /// The account is closed. Whether the change was made is not known.
    Closed,
}
