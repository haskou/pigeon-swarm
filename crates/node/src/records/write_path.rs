// SPDX-License-Identifier: AGPL-3.0-only
//! The write path of the record stores that keep a floor (PS-370): decide
//! outside the locks, store inside one transaction.
//!
//! **Signature checks hold no lock.** A store used to decide inside its
//! `BEGIN IMMEDIATE` transaction, with the store's mutex held and the database
//! write lock taken, so one publisher whose records are expensive to check kept
//! every other account waiting. The path here is optimistic:
//!
//! 1. read the account's row without the write lock and decide on it (floor
//!    checks, signatures). An answer that needs no write (`STALE`, a retry,
//!    `INVALID`) is given here and never takes the write lock;
//! 2. only for a change to store: take the write lock, let the publication
//!    re-check what the lookup before the lock cannot guarantee
//!    ([`Publication::guard`]), read the row again, and if it is not the row
//!    the decision used, decide again under the lock (rare: another write for
//!    the same account got in between). Then store and commit.
//!
//! So what is stored was decided on the very row it replaces, as ADR 0014
//! section 2.5 step 6 requires, but the cost of the signatures is paid outside.
//!
//! **One slot, one permit (PS-397, holder note H4).** The caller passes the
//! [`Slot`] of the request. The decision asks it right before its first
//! signature, and the permit it gets stays with the slot until this function
//! returns, the commit included. So a decision made again under the write lock
//! finds the slot holding its permit and never waits for one, and no request
//! waits for a permit while it holds the write lock, which would let a request
//! that holds a permit wait for the lock while the holder of the lock waits for
//! a permit. What a request holds across the lock is one permit, which is
//! backpressure and not a cycle: its signature was valid and its record above
//! the floor, and the lock wait is bounded (residual R1 of the spec).

use pigeon_crypto::signature_gate::Slot;
use rusqlite::{Connection, Transaction, TransactionBehavior};

use super::RecordStoreError;
use super::database::RecordDatabase;

/// What the decision on a received record is.
#[derive(Debug)]
pub(super) enum Decided<Change, Answer> {
    /// Answer now; nothing is stored.
    Answer(Answer),
    /// Store this change; the answer comes with the store.
    Write(Change),
}

/// One kind of record, as the write path needs it.
pub(super) trait Publication {
    /// What the store holds for the account, as read: compared by value to see
    /// whether the row changed between the decision and the lock.
    type Row: PartialEq;
    /// What a decision stores.
    type Change;
    /// What the publisher is told.
    type Answer;

    /// Reads the row of the account through `connection`.
    fn read(&self, connection: &Connection) -> Result<Self::Row, RecordStoreError>;

    /// Decides on `row`: the cheap checks, then the signatures, which ask `slot`
    /// right before the first one. Holds no lock of its own; when it runs again
    /// under the write lock `slot` already holds its permit and does not wait.
    ///
    /// # Errors
    /// [`RecordStoreError::VerificationsBusy`] when the gate is full: nothing was
    /// decided.
    fn decide(
        &self,
        row: &Self::Row,
        slot: &mut Slot<'_>,
    ) -> Result<Decided<Self::Change, Self::Answer>, RecordStoreError>;

    /// Inside the write transaction, before the row is read again: the checks
    /// that the decision cannot make from the row alone (the keys it used are
    /// still the account's). `Some` answers and stores nothing.
    fn guard(&self, connection: &Connection) -> Result<Option<Self::Answer>, RecordStoreError>;

    /// Stores `change`, which was decided on `row`, inside `transaction`; the
    /// answer to give once it commits.
    fn store(
        &self,
        transaction: &Transaction<'_>,
        row: &Self::Row,
        change: &Self::Change,
    ) -> Result<Self::Answer, RecordStoreError>;

    /// The answer for a store that the database refused because the account has
    /// no `IdentityDoc` (the abort of the guard triggers): `UNKNOWN_ACCOUNT`, for
    /// the records that have it. `None` keeps the refusal an error.
    fn missing_account(&self) -> Option<Self::Answer> {
        None
    }

    /// Called after the commit, with the write connection still held, for state
    /// kept in memory that must follow the commit and never run ahead of it.
    fn committed(&self, _change: &Self::Change) {}
}

/// Runs `publication`: the decision outside the locks, the store in one
/// transaction.
///
/// # Errors
/// [`RecordStoreError`] when the database fails or a stored row is corrupt;
/// [`RecordStoreError::VerificationsBusy`] when the gate is full. Nothing was
/// changed.
pub(super) fn publish<P: Publication>(
    database: &RecordDatabase,
    publication: &P,
    slot: &mut Slot<'_>,
) -> Result<P::Answer, RecordStoreError> {
    let snapshot = publication.read(&database.reader())?;
    super::probe::reached();
    let change = match publication.decide(&snapshot, slot)? {
        Decided::Answer(answer) => return Ok(answer),
        Decided::Write(change) => change,
    };
    super::probe::decided();
    let mut writer = database.writer();
    let transaction = writer.transaction_with_behavior(TransactionBehavior::Immediate)?;
    if let Some(answer) = publication.guard(&transaction)? {
        return Ok(answer);
    }
    let current = publication.read(&transaction)?;
    let (row, change) = if current == snapshot {
        (snapshot, change)
    } else {
        match publication.decide(&current, slot)? {
            Decided::Answer(answer) => return Ok(answer),
            Decided::Write(change) => (current, change),
        }
    };
    // Dropping the transaction on an error or an early answer rolls it back.
    let answer = match publication.store(&transaction, &row, &change) {
        Ok(answer) => answer,
        Err(error) if error.is_missing_identity_doc() => {
            return publication.missing_account().ok_or(error);
        }
        Err(error) => return Err(error),
    };
    transaction.commit()?;
    publication.committed(&change);
    Ok(answer)
}
