// SPDX-License-Identifier: AGPL-3.0-only
//! Why a password was refused ([`PasswordRefusal`]), and for a new password
//! with a character it cannot hold, where that character is: the position the
//! one scan of `pigeon_crypto::password` finds (ADR 0002 section 2.2.1), so a
//! client never needs a copy of the Unicode rule. The position is read with
//! [`ProfileError::refused_character_position`] and never printed; the kind of
//! the refusal, with [`ProfileError::password_refusal_kind`].

use std::{fmt, num::NonZeroUsize};

use pigeon_crypto::{error::PasswordError, password::first_unassigned_position};

use super::ProfileError;
use crate::error::PasswordCause;

/// Why a password was refused. It prints as its cause, and like its cause it
/// has no source; the position of a refused character of a new password is
/// never printed, not even by `Debug`.
#[derive(Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("{cause}")]
pub struct PasswordRefusal {
    /// The refusal of the password rules.
    pub(crate) cause: PasswordCause,
    /// For a new password with a character it cannot hold: the 1-based
    /// position of the first one among the code points as typed.
    pub(crate) position: Option<NonZeroUsize>,
}

/// The kind of a refused password, one text of the client each. Data-free: no
/// character, position or length of the password.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[expect(
    clippy::exhaustive_enums,
    reason = "the kinds of a refused password, each its own text; the client must see a new one at compile time"
)]
pub enum PasswordRefusalKind {
    /// Nothing is left after normalization.
    Empty,
    /// A new password with fewer characters than the floor (ADR 0002 section
    /// 2.2.1).
    TooShort,
    /// Longer than the limit, as typed or once normalized; nothing is cut.
    TooLong,
    /// A new password with a character it cannot hold; its position is
    /// [`ProfileError::refused_character_position`].
    CharacterNotAllowed,
}

impl PasswordRefusal {
    /// The kind of this refusal: read by the client through
    /// [`ProfileError::password_refusal_kind`].
    const fn kind(&self) -> PasswordRefusalKind {
        match self.cause.0 {
            PasswordError::Empty => PasswordRefusalKind::Empty,
            PasswordError::TooShort => PasswordRefusalKind::TooShort,
            PasswordError::TooLong => PasswordRefusalKind::TooLong,
            PasswordError::UnassignedCodePoint => PasswordRefusalKind::CharacterNotAllowed,
        }
    }

    /// A refusal with no position.
    pub(crate) const fn of(error: PasswordError) -> Self {
        Self {
            cause: PasswordCause(error),
            position: None,
        }
    }
}

/// The cause only: a log of the error shows no position.
impl fmt::Debug for PasswordRefusal {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("PasswordRefusal")
            .field("cause", &self.cause)
            .finish_non_exhaustive()
    }
}

impl From<PasswordError> for ProfileError {
    fn from(error: PasswordError) -> Self {
        Self::Password(PasswordRefusal::of(error))
    }
}

impl ProfileError {
    /// The kind of a refused password (a new one, or one typed to unlock), or
    /// `None` for every other error. The client picks its text from it, never
    /// from the message.
    #[must_use]
    pub const fn password_refusal_kind(&self) -> Option<PasswordRefusalKind> {
        match self {
            Self::Password(refusal) => Some(refusal.kind()),
            _ => None,
        }
    }

    /// For a new password refused for a character it cannot hold (creation,
    /// `check_new`, a password change): the 1-based position of the first such
    /// character among the code points as typed, before NFKC (ADR 0002 section
    /// 2.2.1). `None` for every other error. The client names the position;
    /// the error text never does.
    #[must_use]
    pub const fn refused_character_position(&self) -> Option<NonZeroUsize> {
        match self {
            Self::Password(refusal) => refusal.position,
            _ => None,
        }
    }

    /// This error with the position of the refused character of `typed`, when
    /// it is the refusal of such a character; any other error unchanged. The
    /// one place the position is attached: the entries that take a new
    /// password call it with the text they were given.
    pub(crate) fn naming_the_refused_character(self, typed: &[u8]) -> Self {
        match (self, std::str::from_utf8(typed)) {
            (
                Self::Password(PasswordRefusal {
                    cause: PasswordCause(PasswordError::UnassignedCodePoint),
                    ..
                }),
                Ok(text),
            ) => Self::Password(PasswordRefusal {
                cause: PasswordCause(PasswordError::UnassignedCodePoint),
                position: first_unassigned_position(text),
            }),
            (other, _) => other,
        }
    }
}

#[cfg(test)]
mod tests;
