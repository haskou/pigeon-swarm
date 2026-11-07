// SPDX-License-Identifier: AGPL-3.0-only
//! The failure of a record store: the backend, or state that cannot be trusted.

use pigeon_crypto::error::RecordError;

use super::database::MISSING_IDENTITY_DOC_MESSAGE;

/// Why a record store could not answer. A protocol refusal (`STALE`,
/// `CONFLICT`, `INVALID`...) is not an error: it is a
/// [`PublishOutcome`](super::device_list::PublishOutcome). Every variant but
/// [`RecordStoreError::VerificationsBusy`] is a case where the node must answer
/// `INTERNAL` and an operator must look; `VerificationsBusy` is a load shed,
/// answered with nothing at all. Nothing here carries a key, a signature or a
/// record byte.
#[derive(Debug, thiserror::Error)]
pub enum RecordStoreError {
    /// The database failed (disk full, lock timeout, corruption, read-only).
    #[error("record store database failure")]
    Database(#[from] rusqlite::Error),
    /// The stored join of an account is not in its canonical form. Every write
    /// for the account is refused (fail closed): the join is never rebuilt from
    /// the latest list alone, which would forget the revocations learned from
    /// stale lists and from lists refused as `CONFLICT` (ADR 0014 section 2.4;
    /// PS-310 security review).
    #[error("the stored device list join of an account is not valid; its writes are refused")]
    CorruptJoin(#[source] RecordError),
    /// A stored row disagrees with itself (the record and the join are not at
    /// one version, or the format column is not a format). Treated like
    /// [`RecordStoreError::CorruptJoin`].
    #[error("a stored device list row is inconsistent; its writes are refused")]
    InconsistentRow,
    /// A stored `IdentityDoc`, `Profile`, device bundle or prekey pool row does
    /// not decode, does not verify (`IdentityDoc`), belongs to another account
    /// or device, or has a format that is not a format. Writes of the account are
    /// refused (fail closed): the row is never
    /// repaired from the next record, which would drop the floor (ADR 0014
    /// section 2.10, "a floor that is dropped ... is a rollback hole").
    #[error("a stored identity record is not valid; its writes are refused")]
    CorruptRecord,
    /// The decision code reached a state that the checks before it exclude.
    /// Refused rather than guessed.
    #[error("the device list decision reached an impossible state")]
    ImpossibleVerdict,
    /// The account key lookup or the purge hook failed. The reason belongs to
    /// the implementor of the port, which must not put a secret in it.
    #[error("a record store collaborator failed")]
    Collaborator(#[source] Box<dyn std::error::Error + Send + Sync>),
    /// Every verification place is taken and the wait queue is full (spec 4.5,
    /// "Verification limit and its wait queue"): no signature ran and nothing
    /// about the record was decided or stored. **Not a failure of the node**: it
    /// is answered with no answer at all, the stream ends like one over the
    /// rate, never as `INTERNAL` (which would also log an error for each dropped
    /// request) and never as `INVALID` or `STALE` (which say something about the
    /// record).
    #[error("every record verification place is taken and the wait queue is full")]
    VerificationsBusy,
    /// A removal or purge helper asked to delete record rows without an open
    /// transaction. The delete flag would then be committed on its own and
    /// would let every later delete through, so the helper refuses instead.
    #[error("a record deletion helper ran outside a transaction")]
    DeleteGuardOutsideTransaction,
}

impl RecordStoreError {
    /// Whether the database refused a row because its account has no stored
    /// `IdentityDoc`: the abort of the guard triggers (`database` module). The
    /// stores answer it as `UNKNOWN_ACCOUNT`, not as a failure of the node.
    #[must_use]
    pub(super) fn is_missing_identity_doc(&self) -> bool {
        matches!(
            self,
            Self::Database(rusqlite::Error::SqliteFailure(failure, Some(message)))
                if failure.code == rusqlite::ErrorCode::ConstraintViolation
                    && message == MISSING_IDENTITY_DOC_MESSAGE
        )
    }
}
