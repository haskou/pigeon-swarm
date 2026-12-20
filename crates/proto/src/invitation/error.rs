// SPDX-License-Identifier: AGPL-3.0-only
//! Why an invitation was refused. Every variant has the same text and none
//! carries a byte of the input, so a refusal shows an attacker nothing about
//! which check fired and never echoes what was sent.

use std::fmt;

/// The text of every refusal.
const REFUSAL_TEXT: &str = "not a valid invitation";

/// The refusal of an invitation. The variants are for the caller's logic and
/// tests; the text of each is `not a valid invitation`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum InvitationError {
    /// The raw input is over the text cap.
    TooLong,
    /// The decoded payload would be over the payload cap.
    PayloadTooLong,
    /// The entry count is 0 or over the entry cap.
    EntryCount,
    /// An entry length is over the entry cap.
    EntryTooLong,
    /// The text, a field or an entry is not in the one canonical form.
    Malformed,
    /// The invitation is valid until a time that is not after now.
    Expired,
    /// The expiry is further ahead than any honest producer makes it.
    ExpiresTooFar,
}

impl fmt::Display for InvitationError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(REFUSAL_TEXT)
    }
}

impl std::error::Error for InvitationError {}
