// SPDX-License-Identifier: AGPL-3.0-only
//! The write path of the record stores that keep a floor (ADR 0014 section 2.5 step 6):
//! **signature checks hold no lock**, so one publisher whose records are expensive to check
//! cannot keep every other account waiting. Decide outside the locks, store in one transaction:
//!
//! 1. read the account's row without the write lock and decide on it; an answer that needs no
//!    write (`STALE`, a retry, `INVALID`) is given here;
//! 2. only for a change to store: take the write lock, let the publication re-check
//!    ([`Publication::guard`]), read the row again, decide again if it changed, store, commit.
//!
//! **One slot, one permit.** The [`Slot`] of the request keeps the permit taken before the first
//! signature until this function returns, so a decision made again under the write lock never
//! waits for a permit: that would be a cycle (a permit holder waits for the lock, the lock
//! holder for a permit). One permit held across the bounded lock wait is backpressure, not a
//! cycle (residual R1 of the spec).

use pigeon_crypto::signature_gate::Slot;
use rusqlite::{Connection, Transaction, TransactionBehavior};

use super::RecordStoreError;
use super::database::RecordDatabase;
use super::members::Refresh;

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

    /// The new read of the account by the members in memory, when the commit may change
    /// what they hold (ADR 0039 section 2.3). Made before the commit.
    fn member(&self) -> Option<Refresh<'_>> {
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
    commit(transaction, publication.member())?;
    publication.committed(&change);
    Ok(answer)
}

/// Commits `transaction`, then runs `refresh` whatever the commit answered: a commit
/// that answers an error may have changed the file. The transaction is gone by then.
///
/// # Errors
/// [`RecordStoreError::Database`]: the answer of the commit.
pub(super) fn commit(
    transaction: Transaction<'_>,
    refresh: Option<Refresh<'_>>,
) -> Result<(), RecordStoreError> {
    let committed = super::probe::commit(transaction);
    if let Some(refresh) = refresh {
        refresh.run();
    }
    Ok(committed?)
}
