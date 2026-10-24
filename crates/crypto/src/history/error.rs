// SPDX-License-Identifier: AGPL-3.0-only
//! The typed error of the history format (ADR 0019 section 2.7: one `thiserror`
//! enum, no secret data, no echo of input bytes). It lives next to the format
//! because `error.rs` is at the file-size limit of the handbook.

use thiserror::Error;

/// Why the header of an encrypted history object was refused (ADR 0019
/// sections 2.5, 2.7 and 2.9; ADR 0012 AG3 and AG4).
///
/// Each variant is final and was decided before any key derivation. None carries
/// a byte of the input, so the error cannot leak the object it refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
pub enum HistoryError {
    /// Empty input, or fewer than 35 bytes for the header.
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
}
