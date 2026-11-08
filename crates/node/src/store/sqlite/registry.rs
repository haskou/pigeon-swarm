// SPDX-License-Identifier: AGPL-3.0-only
//! Mailbox registry of the `SQLite` adapter: the [`MailboxRegistry`]
//! implementation over the `mailbox_registrations` and `mailbox_tombstones`
//! tables (schema v2, see [`registry_schema`](super::registry_schema)).
//!
//! The accept rule is [`decide`], the same function the in-memory adapter
//! uses. Here it runs inside a `BEGIN IMMEDIATE` transaction, so the floor
//! lookup, the signature check, the quota count and the write are one step even
//! when a second handle (another process) registers at the same time. The
//! count is a table scan, so [`decide`] asks for it only on the admission path
//! (ADR 0021 section 2.14). Every
//! record is re-parsed with `pigeon-crypto` when it is read, and its mailbox id
//! must be the hash of its key: a corrupt row is an error, never "no
//! registration".

use pigeon_crypto::mailbox_registration::MailboxRegistration;
use pigeon_proto::mailbox::MailboxId;
use rusqlite::{Connection, OptionalExtension as _, Transaction, TransactionBehavior, params};

use super::{
    SqliteInner, SqliteMailboxStore,
    stand_in::{StandInRecord, StoredColumns},
};
use crate::{
    registration::AdmissionPolicy,
    registry::{Decision, MailboxRegistry, RegisterOutcome, StoredFloor, decide, outcome_of},
    store::{StoreError, lock},
};

impl MailboxRegistry for SqliteMailboxStore {
    fn register(
        &self,
        record: &MailboxRegistration,
        admission: AdmissionPolicy,
    ) -> Result<RegisterOutcome, StoreError> {
        let mut guard = lock(&self.inner);
        let SqliteInner { conn, .. } = &mut *guard;
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let mailbox_id = record.mailbox_id();
        let floor = load_floor(&tx, &mailbox_id, &self.stand_in)?;
        let decision = decide(record, &floor, || count_registrations(&tx), admission)?;
        if matches!(decision, Decision::Insert | Decision::Replace) {
            store_record(&tx, &mailbox_id, record)?;
        }
        // A refusal changes nothing; committing an unchanged transaction is
        // cheap and ends the write lock.
        tx.commit()?;
        Ok(outcome_of(decision))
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

#[cfg(test)]
mod tests;
