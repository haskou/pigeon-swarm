// SPDX-License-Identifier: AGPL-3.0-only
//! Mailbox registry of the `SQLite` adapter: the [`MailboxRegistry`]
//! implementation over the `mailbox_registrations` and `mailbox_tombstones`
//! tables (schema v2, see [`registry_schema`](super::registry_schema)).
//!
//! The signature of a record is checked first, before the store mutex is taken
//! ([`verify_before_lock`]), so a bad signature costs no lock, no floor read and
//! no transaction. Under the mutex the accept rule is [`decide_verified`], the
//! same function the in-memory adapter uses, and it first runs on plain reads
//! (no `BEGIN`): a refusal, a repeat and a quota refusal return without a write
//! transaction. Only a decision to write opens `BEGIN IMMEDIATE`, re-reads the
//! floor and decides again on the same verified record (no second signature
//! check), so the floor lookup, the quota count and the write are one step even
//! when a second handle (another process) registers at the same time. The count
//! is a table scan, so [`decide_verified`] asks for it only on the admission
//! path (ADR 0021 section 2.14). Every record is re-parsed with `pigeon-crypto`
//! when it is read, and its mailbox id must be the hash of its key: a corrupt
//! row is an error, never "no registration".

use pigeon_crypto::mailbox_registration::MailboxRegistration;
use pigeon_proto::mailbox::MailboxId;
use rusqlite::{Connection, OptionalExtension as _, Transaction, TransactionBehavior, params};

use super::{
    SqliteInner, SqliteMailboxStore,
    stand_in::{StandInRecord, StoredColumns},
};
use crate::{
    registration::AdmissionPolicy,
    registry::{
        Decision, MailboxRegistry, RegisterOutcome, SignedRecord, StoredFloor, decide_verified,
        outcome_of, verify_before_lock,
    },
    store::{StoreError, lock},
};

impl MailboxRegistry for SqliteMailboxStore {
    fn register(
        &self,
        record: &MailboxRegistration,
        admission: AdmissionPolicy,
    ) -> Result<RegisterOutcome, StoreError> {
        let signed = match verify_before_lock(record) {
            Ok(signed) => signed,
            Err(refusal) => return Ok(refusal),
        };
        let mut guard = lock(&self.inner);
        let SqliteInner { conn, .. } = &mut *guard;
        // Plain reads first: only a decision to write opens a transaction.
        let floor = load_floor(conn, signed.mailbox_id(), &self.stand_in)?;
        let decision = decide_verified(
            signed.verified(),
            &floor,
            || count_registrations(conn),
            admission,
        )?;
        if !matches!(decision, Decision::Insert | Decision::Replace) {
            return Ok(outcome_of(decision));
        }
        race_seam::after_plain_reads();
        self.write_decided(conn, &signed, admission)
    }

    fn registration(
        &self,
        mailbox_id: &MailboxId,
    ) -> Result<Option<MailboxRegistration>, StoreError> {
        read_registration(&lock(&self.inner).conn, mailbox_id, &self.stand_in)
    }

    fn remove(&self, mailbox_id: &MailboxId) -> Result<bool, StoreError> {
        let mut guard = lock(&self.inner);
        let SqliteInner { conn, .. } = &mut *guard;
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
        Ok(true)
    }

    fn floor(&self, mailbox_id: &MailboxId) -> Result<StoredFloor, StoreError> {
        load_floor(&lock(&self.inner).conn, mailbox_id, &self.stand_in)
    }

    fn mailbox_count(&self) -> Result<u64, StoreError> {
        count_registrations(&lock(&self.inner).conn)
    }
}

impl SqliteMailboxStore {
    /// The write half of a `Register` that the plain reads decided to store.
    /// Inside `BEGIN IMMEDIATE` the floor is read again and the rule is applied
    /// again to the same verified record: a second handle may have written
    /// since the plain reads, so the first decision is only a reason to open the
    /// transaction. A refusal found here commits nothing.
    fn write_decided(
        &self,
        conn: &mut Connection,
        signed: &SignedRecord,
        admission: AdmissionPolicy,
    ) -> Result<RegisterOutcome, StoreError> {
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let floor = load_floor(&tx, signed.mailbox_id(), &self.stand_in)?;
        let decision = decide_verified(
            signed.verified(),
            &floor,
            || count_registrations(&tx),
            admission,
        )?;
        if matches!(decision, Decision::Insert | Decision::Replace) {
            store_record(&tx, signed.mailbox_id(), signed.record())?;
        }
        tx.commit()?;
        Ok(outcome_of(decision))
    }
}

pub(super) fn count_registrations(conn: &Connection) -> Result<u64, StoreError> {
    let count: i64 = conn.query_row("SELECT COUNT(*) FROM mailbox_registrations", [], |row| {
        row.get(0)
    })?;
    u64::try_from(count)
        .map_err(|_| StoreError("corrupt database: a negative mailbox count".to_owned()))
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
    let bytes: [u8; 8] = bytes
        .try_into()
        .map_err(|_| StoreError("corrupt database: a stored version is not 8 bytes".to_owned()))?;
    Ok(u64::from_be_bytes(bytes))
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
            |row| {
                Ok(StoredColumns {
                    mailbox_key: row.get(0)?,
                    version: row.get(1)?,
                    write_key: row.get(2)?,
                    signature: row.get(3)?,
                })
            },
        )
        .optional()?;
    if let Some(columns) = stored {
        return decode(&columns, mailbox_id).map(Some);
    }
    stand_in.decode_and_drop();
    Ok(None)
}

/// Both keys canonical, the signature 64 bytes, and the id the hash of the
/// mailbox key; anything else is a corrupt database, never "no registration".
pub(super) fn decode(
    columns: &StoredColumns,
    mailbox_id: &MailboxId,
) -> Result<MailboxRegistration, StoreError> {
    let corrupt = |what: &str| StoreError(format!("corrupt database: {what}"));
    let record = MailboxRegistration::from_parts(
        &columns.mailbox_key,
        version_from(&columns.version)?,
        &columns.write_key,
        &columns.signature,
    )
    .map_err(|_| corrupt("a stored registration is not in canonical form"))?;
    if record.mailbox_id() != *mailbox_id {
        return Err(corrupt(
            "a stored registration is filed under another mailbox id",
        ));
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

#[cfg(test)]
mod tests;
