// SPDX-License-Identifier: AGPL-3.0-only
//! The typed error of the history format (ADR 0019 section 2.7: one `thiserror`
//! enum, no secret data, no echo of input bytes). It lives next to the format
//! because `error.rs` is at the file-size limit of the handbook.

use thiserror::Error;

/// Why an encrypted history object was refused or could not be written (ADR 0019
/// sections 2.5, 2.7, 2.8 and 2.9; ADR 0012 AG3 and AG4).
///
/// The first seven variants and `ObjectIdMismatch` and `TooLarge` are decided
/// before any key derivation (section 2.7 steps 1 to 8). `AuthenticationFailed`
/// is the one answer for every chunk and every cause after it. None carries a
/// byte of the input, so the error cannot leak the object it refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
pub enum HistoryError {
    /// Empty input, fewer than 35 bytes for the header, or a body whose length
    /// no canonical chunk sequence has (section 2.7 steps 1, 3 and 7).
    #[error("the history object is malformed")]
    Malformed,
    /// The format version is below the reader's floor (`0` is reserved).
    #[error("the history object has a format version this build no longer reads")]
    FormatVersionBelowFloor,
    /// The format version is newer than this build knows.
    #[error("the history object has a format version this build does not know")]
    FormatVersionUnknown,
    /// The cipher id is below the reader's floor (`0` is reserved).
    #[error("the history object has a cipher this build no longer reads")]
    CipherBelowFloor,
    /// The cipher id is newer than this build knows.
    #[error("the history object has a cipher this build does not know")]
    CipherUnknown,
    /// The key version is below the reader's floor (`0` is reserved).
    #[error("the history object has a key version this build no longer reads")]
    KeyVersionBelowFloor,
    /// The key version is newer than this build knows.
    #[error("the history object has a key version this build does not know")]
    KeyVersionUnknown,
    /// The object id in the header is not the one the reference named
    /// (section 2.7 step 6): a node answered with another object.
    #[error("the history object is not the one that was asked for")]
    ObjectIdMismatch,
    /// The plaintext is above the caller's cap or the format ceiling of
    /// `2^32 - 1` bytes (section 2.7 step 8, section 2.8 step 1).
    #[error("the history plaintext is larger than the allowed size")]
    TooLarge,
    /// A chunk did not verify, or the key does not belong to this object
    /// (section 2.7 step 9). One error for every chunk and every cause: it names
    /// no index, no byte and nothing secret.
    #[error("the history object failed authentication")]
    AuthenticationFailed,
    /// The clock the writer needs for the object id is before 1970 or out of
    /// range (ADR 0013 row 22, `context`).
    #[error("the clock cannot give a valid time for the history object id")]
    ClockUnavailable,
    /// A primitive refused a fixed-size input, or the object just written did
    /// not read back (section 2.8 step 4). Unreachable in practice; typed so
    /// that nothing panics.
    #[error("an internal error occurred while handling a history object")]
    Internal,
}
