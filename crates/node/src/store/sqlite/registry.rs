// SPDX-License-Identifier: AGPL-3.0-only
//! Mailbox registry of the `SQLite` adapter: the [`MailboxRegistry`] implementation over the
//! `mailbox_registrations` and `mailbox_tombstones` tables (see
//! [`registry_schema`](super::registry_schema)).
//!
//! The signature is checked first, before the store mutex ([`verify_before_lock`]). Under the
//! mutex the accept rule is [`decide_verified`], first on plain reads: a refusal, a repeat and a
//! quota refusal return without a write transaction. Only a decision to write opens `BEGIN
//! IMMEDIATE`, re-reads the floor and decides again on the same verified record, so the floor
//! lookup, the quota count and the write are one step even across handles.
//!
//! **The count is kept, not scanned** ([`RegisteredCount`]): a quota refusal costs one
//! `PRAGMA data_version` read (ADR 0021 section 2.14). **The commits of one mailbox are bounded**
//! by `MailboxCommitBuckets`: asked before the write transaction, charged after the commit
//! returned `Ok`. **A store that is not told to a stranger** answers a request with no key and no
//! live token from [`KnownKeys`](super::known_keys::KnownKeys), before the mutex. Every record is
//! re-parsed with `pigeon-crypto` when read: a corrupt row is an error, never "no registration".

use pigeon_crypto::{
    admission_token::AdmissionTokenHash, mailbox_registration::MailboxRegistration,
};
use pigeon_proto::mailbox_id::MailboxId;
use rusqlite::{Connection, OptionalExtension as _, Row, Transaction, TransactionBehavior, params};

use super::{
    SqliteInner, SqliteMailboxStore, admission_tokens,
    stand_in::{StandInRecord, StoredColumns},
};
use crate::{
    connection_gate::{LevelCaps, SourceKeys},
    registry::{
        Admission, AdmissionPolicy, Decision, DecisionReads, MailboxRegistry, RegisterOutcome,
        RegisterRefusal, SignedRecord, StoredFloor, decide_verified, outcome_of,
        prefix_share::PrefixShare,
        rate::{MailboxCommitBuckets, commit_clock},
        verify_before_lock,
    },
    store::{Corruption, StoreError, lock},
};

/// What `Register` keeps in memory under the store mutex: the registered count, the commit
/// bucket of each mailbox and the share of each source key.
#[derive(Debug, Default)]
pub(super) struct RegistryState {
    /// The registered mailboxes, counted once at open and kept by bookkeeping.
    pub(super) registered: RegisteredCount,
    /// The accepted `Register` commits of each mailbox this handle made, which a restart
    /// forgets (per handle, `MailboxCommitBuckets`).
    commits: MailboxCommitBuckets,
    /// The mailboxes each source key registered on an open node, in memory only
    /// (`PrefixShare`): a restart starts it from the mailboxes held.
    pub(super) share: PrefixShare,
}

/// What the accept rule reads from the file and the handle's memory: the connection (or the
/// write transaction it derefs from) and the state of `Register`.
struct SqliteReads<'a> {
    conn: &'a Connection,
    state: &'a mut RegistryState,
    signed: &'a SignedRecord,
}

impl DecisionReads for SqliteReads<'_> {
    fn count_registered(&mut self) -> Result<u64, StoreError> {
        self.state.registered.current(self.conn)
    }

    fn token_admits(
        &mut self,
        token: &AdmissionTokenHash,
        now_ms: u64,
    ) -> Result<bool, StoreError> {
        admission_tokens::is_live(self.conn, token, now_ms)
    }

    fn share_has_room(&self, source: Option<SourceKeys>, caps: &LevelCaps) -> bool {
        self.state.share.has_room(source, caps)
    }

    fn has_commit_token(&mut self) -> bool {
        has_commit_token(&mut self.state.commits, self.signed)
    }
}

impl MailboxRegistry for SqliteMailboxStore {
    fn register(
        &self,
        record: &MailboxRegistration,
        admission: Admission,
    ) -> Result<RegisterOutcome, StoreError> {
        let signed = match verify_before_lock(record) {
            Ok(signed) => signed,
            Err(refusal) => return Ok(refusal),
        };
        if let Some(known) = &self.known
            && known.refuses(signed.mailbox_id(), &admission)
        {
            return Ok(outcome_of(Decision::Refuse(RegisterRefusal::Closed)));
        }
        let mut guard = lock(&self.inner);
        let decision = {
            let SqliteInner { conn, registry, .. } = &mut *guard;
            // Plain reads first: only a decision to write opens a transaction.
            let floor = load_floor(conn, signed.mailbox_id(), &self.stand_in)?;
            let decision = decide_verified(
                signed.verified(),
                &floor,
                &admission,
                &mut SqliteReads {
                    conn,
                    state: registry,
                    signed: &signed,
                },
            )?;
            mark_commit_refusal(&mut registry.commits, &signed, decision);
            decision
        };
        if !matches!(decision, Decision::Insert { .. } | Decision::Replace) {
            self.tell_known(decision, &signed, &admission);
            return Ok(outcome_of(decision));
        }
        race_seam::after_plain_reads();
        self.write_decided(&mut guard, &signed, &admission)
    }

    fn registration(
        &self,
        mailbox_id: &MailboxId,
    ) -> Result<Option<MailboxRegistration>, StoreError> {
        if let Some(known) = &self.known {
            return Ok(known.registration(mailbox_id));
        }
        read_registration(&lock(&self.inner).conn, mailbox_id, &self.stand_in)
    }

    fn remove(&self, mailbox_id: &MailboxId) -> Result<bool, StoreError> {
        let mut guard = lock(&self.inner);
        let SqliteInner { conn, registry, .. } = &mut *guard;
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let Some(held) = read_registration(&tx, mailbox_id, &self.stand_in)? else {
            return Ok(false);
        };
        tx.execute(
            "DELETE FROM mailbox_registrations WHERE mailbox_id = ?1",
            [mailbox_id.as_bytes().as_slice()],
        )?;
        write_tombstone(&tx, mailbox_id, held.version())?;
        tx.commit()?;
        // The commit bucket is not touched: a drop on removal would be a reset.
        registry.registered.removed();
        registry.share.release(mailbox_id);
        if let Some(known) = &self.known {
            known.forget(mailbox_id);
        }
        Ok(true)
    }

    fn floor(&self, mailbox_id: &MailboxId) -> Result<StoredFloor, StoreError> {
        load_floor(&lock(&self.inner).conn, mailbox_id, &self.stand_in)
    }

    fn mailbox_count(&self) -> Result<u64, StoreError> {
        let mut guard = lock(&self.inner);
        let SqliteInner { conn, registry, .. } = &mut *guard;
        registry.registered.current(conn)
    }
}

impl SqliteMailboxStore {
    /// The write half of a `Register` that the plain reads decided to store.
    /// Inside `BEGIN IMMEDIATE` the floor is read again and the rule is applied
    /// again to the same verified record: a second handle may have written
    /// since the plain reads, so the first decision is only a reason to open the
    /// transaction. A refusal found here commits nothing.
    ///
    /// A new mailbox on a token node spends its token in this transaction, after
    /// the record is stored: the delete must remove exactly one unexpired row,
    /// else the transaction is dropped (rolled back) and the answer is `Closed`,
    /// so a token admits one mailbox and a record is never stored for a token
    /// that was not spent.
    ///
    /// The count, the share and the bucket change only after `commit` returned
    /// `Ok`, on the decision made inside this transaction: a failed commit, a
    /// refusal and a repeat charge and count nothing.
    fn write_decided(
        &self,
        inner: &mut SqliteInner,
        signed: &SignedRecord,
        admission: &Admission,
    ) -> Result<RegisterOutcome, StoreError> {
        let SqliteInner { conn, registry, .. } = inner;
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let floor = load_floor(&tx, signed.mailbox_id(), &self.stand_in)?;
        let decision = decide_verified(
            signed.verified(),
            &floor,
            admission,
            &mut SqliteReads {
                conn: &tx,
                state: registry,
                signed,
            },
        )?;
        if matches!(decision, Decision::Insert { .. } | Decision::Replace) {
            store_record(&tx, signed.mailbox_id(), signed.record())?;
        }
        if let Decision::Insert { spend: Some(token) } = decision
            && !admission_tokens::spend(&tx, &token, admission.now_ms)?
        {
            // Dropped, not committed: the record goes with it.
            let refused = Decision::Refuse(RegisterRefusal::Closed);
            self.tell_known(refused, signed, admission);
            return Ok(outcome_of(refused));
        }
        tx.commit()?;
        self.tell_known(decision, signed, admission);
        mark_commit_refusal(&mut registry.commits, signed, decision);
        match decision {
            Decision::Insert { .. } => {
                registry.registered.inserted();
                registry.commits.charge(signed.mailbox_id(), commit_clock());
                if matches!(admission.policy, AdmissionPolicy::Open { .. }) {
                    registry
                        .share
                        .charge(admission.source, *signed.mailbox_id());
                }
            }
            Decision::Replace => registry.commits.charge(signed.mailbox_id(), commit_clock()),
            Decision::Keep | Decision::Refuse(_) => {}
        }
        Ok(outcome_of(decision))
    }

    /// Takes `decision` over into the table in memory, if this store has one: under the
    /// store lock, and only once the file says the same.
    fn tell_known(&self, decision: Decision, signed: &SignedRecord, admission: &Admission) {
        if let Some(known) = &self.known {
            known.follow(decision, signed, admission);
        }
    }
}

/// Whether the commit bucket of the record's mailbox takes this version now.
fn has_commit_token(commits: &mut MailboxCommitBuckets, signed: &SignedRecord) -> bool {
    commits.has_token(
        signed.mailbox_id(),
        signed.record().version(),
        commit_clock(),
    )
}

/// Raises the mark of the bucket when `decision` refused the record as
/// `CommitRate`: only here, under the store mutex, never inside the pure
/// closure of `decide_verified`.
fn mark_commit_refusal(
    commits: &mut MailboxCommitBuckets,
    signed: &SignedRecord,
    decision: Decision,
) {
    if decision == Decision::Refuse(RegisterRefusal::CommitRate) {
        commits.mark_refused(signed.mailbox_id(), signed.record().version());
    }
}

/// The number of registered mailboxes the store last counted, and the `PRAGMA
/// data_version` read just before that count. It lives in `SqliteInner`, under
/// the store mutex, and is the one source of the count for `register` (the plain
/// reads and the write transaction alike) and for `mailbox_count`.
///
/// `data_version` changes when *another connection* committed to the file and
/// never for a commit of this connection (SQLite documentation of the pragma).
/// So a kept count is right while the version is the one it was read at, this
/// store's own commits keep it right by bookkeeping ([`inserted`], [`removed`]),
/// and a different version means a second handle wrote: the count is read again.
///
/// The version is read *before* the count: a commit between the two only causes
/// one spare recount next time, while the other order would keep a count older
/// than its version and let a second handle's insert go unseen, past
/// `max_mailboxes`. A new value has no version yet, so its first [`current`]
/// counts: `init` uses that, which keeps the read order in one place.
///
/// [`inserted`]: Self::inserted
/// [`removed`]: Self::removed
/// [`current`]: Self::current
#[derive(Debug, Default)]
pub(super) struct RegisteredCount {
    count: u64,
    /// The version the count was read at; `None` forces the next recount.
    data_version: Option<i64>,
}

impl RegisteredCount {
    /// The registered mailboxes now: the kept count, recounted only when a second
    /// handle committed since the last count. A refusal for the quota that finds
    /// the version unchanged costs this one pragma read, no scan.
    pub(super) fn current(&mut self, conn: &Connection) -> Result<u64, StoreError> {
        let seen = read_data_version(conn)?;
        if self.data_version != Some(seen) {
            count_seam::after_version_read();
            self.count = count_registrations(conn)?;
            self.data_version = Some(seen);
        }
        Ok(self.count)
    }

    /// One more registered mailbox, after the commit of an insert returned `Ok`.
    fn inserted(&mut self) {
        match self.count.checked_add(1) {
            Some(count) => self.count = count,
            None => self.data_version = None,
        }
    }

    /// One mailbox less, after the commit of a removal that deleted a row
    /// returned `Ok`. A count that would go below zero was stale: it is read
    /// again, never wrapped.
    fn removed(&mut self) {
        match self.count.checked_sub(1) {
            Some(count) => self.count = count,
            None => self.data_version = None,
        }
    }
}

fn read_data_version(conn: &Connection) -> Result<i64, StoreError> {
    Ok(conn.query_row("PRAGMA data_version", [], |row| row.get(0))?)
}

fn count_registrations(conn: &Connection) -> Result<u64, StoreError> {
    count_seam::counted();
    let count: i64 = conn.query_row("SELECT COUNT(*) FROM mailbox_registrations", [], |row| {
        row.get(0)
    })?;
    Ok(Corruption::NegativeMailboxCount.unsigned(count)?)
}

/// Stores `record` and clears the tombstone of its id (the record's version is
/// above it), in the caller's transaction.
fn store_record(
    tx: &Transaction<'_>,
    mailbox_id: &MailboxId,
    record: &MailboxRegistration,
) -> Result<(), StoreError> {
    tx.execute(
        "INSERT OR REPLACE INTO mailbox_registrations
             (mailbox_id, mailbox_public_key, version, write_public_key, signature)
         VALUES (?1, ?2, ?3, ?4, ?5)",
        params![
            mailbox_id.as_bytes().as_slice(),
            record.mailbox_public_key().serialize().as_slice(),
            record.version().to_be_bytes().as_slice(),
            record.write_public_key().serialize().as_slice(),
            record.signature().as_bytes().as_slice(),
        ],
    )?;
    tx.execute(
        "DELETE FROM mailbox_tombstones WHERE mailbox_id = ?1",
        [mailbox_id.as_bytes().as_slice()],
    )?;
    Ok(())
}

fn write_tombstone(
    tx: &Transaction<'_>,
    mailbox_id: &MailboxId,
    highest_version: u64,
) -> Result<(), StoreError> {
    tx.execute(
        "INSERT OR REPLACE INTO mailbox_tombstones (mailbox_id, highest_version)
         VALUES (?1, ?2)",
        params![
            mailbox_id.as_bytes().as_slice(),
            highest_version.to_be_bytes().as_slice()
        ],
    )?;
    Ok(())
}

/// What the tables hold for `mailbox_id`: the record, else the tombstone.
fn load_floor(
    conn: &Connection,
    mailbox_id: &MailboxId,
    stand_in: &StandInRecord,
) -> Result<StoredFloor, StoreError> {
    if let Some(held) = read_registration(conn, mailbox_id, stand_in)? {
        return Ok(StoredFloor::Held(held));
    }
    let stored: Option<Vec<u8>> = conn
        .query_row(
            "SELECT highest_version FROM mailbox_tombstones WHERE mailbox_id = ?1",
            [mailbox_id.as_bytes().as_slice()],
            |row| row.get(0),
        )
        .optional()?;
    stored.map_or(Ok(StoredFloor::Unset), |bytes| {
        Ok(StoredFloor::Tombstone {
            highest_version: version_from(&bytes)?,
        })
    })
}

fn version_from(bytes: &[u8]) -> Result<u64, StoreError> {
    Ok(Corruption::VersionLength.big_endian_u64(bytes)?)
}

/// The stored record, re-parsed on the way out (see [`decode`]). A lookup that
/// finds nothing decodes the stand-in record and drops it, so a hit and a miss
/// cost the same (ADR 0021 section 2.5, [`StandInRecord`]).
fn read_registration(
    conn: &Connection,
    mailbox_id: &MailboxId,
    stand_in: &StandInRecord,
) -> Result<Option<MailboxRegistration>, StoreError> {
    let stored: Option<StoredColumns> = conn
        .query_row(
            "SELECT mailbox_public_key, version, write_public_key, signature
             FROM mailbox_registrations WHERE mailbox_id = ?1",
            [mailbox_id.as_bytes().as_slice()],
            columns_of,
        )
        .optional()?;
    if let Some(columns) = stored {
        return decode(&columns, mailbox_id).map(Some);
    }
    stand_in.decode_and_drop();
    Ok(None)
}

/// Every registration in the file, each decoded as [`read_registration`] does.
pub(super) fn every_registration(
    conn: &Connection,
) -> Result<Vec<(MailboxId, MailboxRegistration)>, StoreError> {
    let mut statement = conn.prepare(
        "SELECT mailbox_public_key, version, write_public_key, signature, mailbox_id
         FROM mailbox_registrations",
    )?;
    let rows = statement.query_map([], |row| Ok((columns_of(row)?, row.get::<_, Vec<u8>>(4)?)))?;
    rows.map(|row| {
        let (columns, mailbox_id) = row?;
        let mailbox_id =
            MailboxId::from_slice(&mailbox_id).map_err(|_| Corruption::RegistrationMisfiled)?;
        Ok((mailbox_id, decode(&columns, &mailbox_id)?))
    })
    .collect()
}

/// The four columns of a record, which are the first of `row`.
fn columns_of(row: &Row<'_>) -> rusqlite::Result<StoredColumns> {
    Ok(StoredColumns {
        mailbox_key: row.get(0)?,
        version: row.get(1)?,
        write_key: row.get(2)?,
        signature: row.get(3)?,
    })
}

/// Both keys canonical, the signature 64 bytes, and the id the hash of the
/// mailbox key; anything else is a corrupt database, never "no registration".
pub(super) fn decode(
    columns: &StoredColumns,
    mailbox_id: &MailboxId,
) -> Result<MailboxRegistration, StoreError> {
    let record = MailboxRegistration::from_parts(
        &columns.mailbox_key,
        version_from(&columns.version)?,
        &columns.write_key,
        &columns.signature,
    )
    .map_err(|_| Corruption::RegistrationNotCanonical)?;
    if record.mailbox_id() != *mailbox_id {
        return Err(Corruption::RegistrationMisfiled.into());
    }
    Ok(record)
}

/// The moment between the plain reads and `BEGIN IMMEDIATE`, where a second
/// handle (another process) can change the floor or the count. Only a test can
/// act there: it sets a hook that runs once, on its own thread, so the
/// interleaving is chosen and not left to the scheduler.
#[cfg(test)]
mod race_seam {
    use std::cell::RefCell;

    thread_local! {
        static AFTER_PLAIN_READS: RefCell<Option<Box<dyn FnOnce()>>> = const { RefCell::new(None) };
    }

    /// Runs `hook` once, at the next [`after_plain_reads`] of this thread.
    pub(super) fn run_once_after_plain_reads(hook: impl FnOnce() + 'static) {
        AFTER_PLAIN_READS.with(|slot| *slot.borrow_mut() = Some(Box::new(hook)));
    }

    /// Called by `register` after a decision to write and before the write
    /// transaction opens.
    pub(super) fn after_plain_reads() {
        let hook = AFTER_PLAIN_READS.with(|slot| slot.borrow_mut().take());
        if let Some(hook) = hook {
            hook();
        }
    }
}

/// In a product build the seam is empty.
#[cfg(not(test))]
mod race_seam {
    /// Nothing happens between the plain reads and the write transaction.
    pub(super) const fn after_plain_reads() {}
}

/// Two places in the counting of registered mailboxes where only a test can act:
/// a counter of the `SELECT COUNT(*)` statements this thread ran, and a hook
/// that runs once between the read of `data_version` and the count (where a
/// second handle can commit, and where the order of the two reads matters).
#[cfg(test)]
mod count_seam {
    use std::cell::{Cell, RefCell};

    thread_local! {
        static COUNTS: Cell<usize> = const { Cell::new(0) };
        static AFTER_VERSION_READ: RefCell<Option<Box<dyn FnOnce()>>> = const { RefCell::new(None) };
    }

    /// Called by every count of the registered mailboxes.
    pub(super) fn counted() {
        COUNTS.with(|counts| counts.set(counts.get() + 1));
    }

    /// How many counts this thread has run so far.
    pub(super) fn counts() -> usize {
        COUNTS.with(Cell::get)
    }

    /// Runs `hook` once, at the next [`after_version_read`] of this thread.
    pub(super) fn run_once_after_version_read(hook: impl FnOnce() + 'static) {
        AFTER_VERSION_READ.with(|slot| *slot.borrow_mut() = Some(Box::new(hook)));
    }

    /// Called after `data_version` was read and before the count runs.
    pub(super) fn after_version_read() {
        let hook = AFTER_VERSION_READ.with(|slot| slot.borrow_mut().take());
        if let Some(hook) = hook {
            hook();
        }
    }
}

/// In a product build the seam is empty.
#[cfg(not(test))]
mod count_seam {
    /// Nothing is counted.
    pub(super) const fn counted() {}

    /// Nothing happens between the version read and the count.
    pub(super) const fn after_version_read() {}
}

#[cfg(test)]
mod tests;
