// SPDX-License-Identifier: AGPL-3.0-only
//! The sessions table, the session records and the seen base keys.
//!
//! A family of [`StoreError`](super::StoreError): its variants are data-free and
//! carry no key, record content or path.

use thiserror::Error;

/// The sessions table, the session records and the seen base keys.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
pub enum SessionError {
    /// A generic writer (`Database::put`, `put_if_absent`, `replace_if` or the
    /// two of a `Transaction`) was given a name in the namespace of the sessions
    /// table (`session.v1.` and what follows). Nothing was written. The error
    /// carries neither the name nor the value (PS-952, ADR 0011 section 2.6).
    #[error("the record name is reserved for the sessions table")]
    ReservedRecordName,
    /// The stored session record is no longer the one the session was read from: another handle or
    /// process wrote it in between (ADR 0011 section 2.6, R1; PS-484). Nothing was written; open
    /// the message or start the send again from the record as it is now.
    #[error("the stored session record changed since it was read")]
    SessionRecordChanged,
    /// A session record could not be written: the session has nothing to export, or the sessions
    /// table refused the row (PS-484). Nothing was written. Carries no record byte.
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
}
