// SPDX-License-Identifier: AGPL-3.0-only
//! What a change of the password of the open account answers.
//!
//! There are three ends, and the difference between the last two decides which
//! password the person tries at the next unlock. A fault with the words "nothing
//! was changed" is one that the account library names as such; an error that this
//! client does not know, and a call with no answer, is never one of them.

use super::first_run::{ProtectRefusal, UnlockFault};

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
