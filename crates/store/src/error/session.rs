// SPDX-License-Identifier: AGPL-3.0-only
//! The sessions table, the session records and the seen base keys.
//!
//! A family of [`StoreError`](super::StoreError): its variants are data-free and
//! carry no key, record content or path.

use thiserror::Error;

/// The sessions table, the session records and the seen base keys.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
pub enum SessionError {
    /// The stored session record is no longer the one the session was read from: another handle or
    /// process wrote it in between (ADR 0011 section 2.6, R1). Nothing was written; open
    /// the message or start the send again from the record as it is now.
    #[error("the stored session record changed since it was read")]
    SessionRecordChanged,
    /// A session record could not be written: the session has nothing to export, or the sessions
    /// table refused the row. Nothing was written. Carries no record byte.
    #[error("the session record could not be written")]
    SessionRecordNotWritten,
    /// A stored seen-base-key record is not the one format byte the store writes (ADR 0011 section
    /// 2.6, "Replay and delivery order"): never read as "not seen" nor written over.
    #[error("the seen base key record is malformed")]
    SeenBaseKeyMalformed,
    /// The base key of a first message was stored since the message was opened: another handle
    /// accepted it. Nothing was written; open the message again from the records as they are now.
    #[error("the base key of this first message was accepted since it was opened")]
    SeenBaseKeyStored,
    /// The base-key list of an account is not exactly what the store writes (ADR 0014 section
    /// 2.6.2): never read as "no list" nor written over, so the fresh states of that account are
    /// refused until the user deletes the contact.
    #[error("the base key list of an account is malformed")]
    BaseKeyListMalformed,
    /// The base-key list of the account no longer holds the bytes its room was decided from.
    /// Nothing was written; decide again from the list as it is now.
    #[error("the base key list changed since its room was decided")]
    BaseKeyListChanged,
    /// The owner state of the account (request, accepted or own) is no longer the one its room
    /// was decided under. Nothing was written; decide again from the records as they are now.
    #[error("the owner of the base key list changed since its room was decided")]
    BaseKeyOwnerChanged,
}
