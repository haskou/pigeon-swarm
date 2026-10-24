// SPDX-License-Identifier: AGPL-3.0-only
//! What the `IdentityDoc` store and the `Profile` store share (ADR 0014
//! sections 2.9 and 2.10): a table with one row per account that holds the
//! received bytes of the highest accepted record and the record format of its
//! signing domain, and the order of the floor checks.
//!
//! **The floor is the version inside the stored record.** It is read back by
//! decoding the stored bytes, never kept as a second number that could
//! disagree with them. A row that does not decode, or that belongs to another
//! account, is [`RecordStoreError::CorruptRecord`], never "no row".

use pigeon_crypto::error::RecordError;
use pigeon_proto::identity_records::ACCOUNT_ID_BYTES;
use rusqlite::{Connection, OptionalExtension as _, params};

use crate::records::RecordStoreError;
use crate::records::device_list::RecordFormat;
use crate::records::identity_doc::AdmissionRefusal;

/// What the node answers to a published `IdentityDoc` or `Profile` (ADR 0014
/// section 2.2). Each variant is one wire answer.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[must_use = "every outcome is an answer to the publisher"]
pub enum RecordPublishOutcome {
    /// The record is stored: the version now served (`PublishRecordResponse`).
    Accepted {
        /// The version now stored.
        version: u64,
    },
    /// The record is byte-identical to the stored one: answered as applied,
    /// nothing changed (section 2.9, the publisher's own retry).
    Identical {
        /// The version stored.
        version: u64,
    },
    /// `STALE` with `current`: the version is at or below the floor, or equal
    /// to it with other bytes. Nothing was verified and nothing was learned.
    Stale {
        /// The floor, the version the node holds.
        current: u64,
    },
    /// The record is in a signing-domain format below the account's ratchet
    /// (ADR 0012 AG6). The wire code is decided with the format ratchet card
    /// (PS-261), which is the only way to produce a higher format.
    FormatRefused,
    /// `INVALID`: size, structure, key form, account, pinned key or signature
    /// failed.
    Invalid(RecordError),
    /// `UNKNOWN_ACCOUNT`: a `Profile` for an account without a stored
    /// `IdentityDoc`. An `IdentityDoc` is never answered with this.
    UnknownAccount,
    /// A first `IdentityDoc` that a client submitted is not admitted
    /// (`REGISTRATION_CLOSED`, `QUOTA_EXCEEDED`, or a network this node does not
    /// serve). Only `publish_from_client` of the `IdentityDoc` store answers it.
    Refused(AdmissionRefusal),
}

/// The two public records that live in a [`RecordTable`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum RecordTable {
    /// `identity_docs`.
    IdentityDoc,
    /// `profiles`.
    Profile,
}

impl RecordTable {
    /// The name of the table. A fixed identifier, never input.
    pub(super) const fn name(self) -> &'static str {
        match self {
            Self::IdentityDoc => "identity_docs",
            Self::Profile => "profiles",
        }
    }

    /// Creates the table if it is missing. `format` is the ratchet of
    /// ADR 0014 section 2.9: room for a `.v2` that PS-261 will produce.
    pub(super) fn create(self, connection: &Connection) -> Result<(), RecordStoreError> {
        connection.execute_batch(&format!(
            "CREATE TABLE IF NOT EXISTS {name} (
                account_id BLOB PRIMARY KEY CHECK (length(account_id) = 32),
                record     BLOB NOT NULL,
                format     INTEGER NOT NULL CHECK (format BETWEEN 1 AND 255)
            ) WITHOUT ROWID;",
            name = self.name()
        ))?;
        Ok(())
    }
}

/// What a record says before its keys are known: the account and the version
/// (ADR 0014 section 2.5 steps 1 and 2).
#[derive(Clone, Copy, Debug)]
pub(super) struct Header {
    pub(super) account_id: [u8; ACCOUNT_ID_BYTES],
    pub(super) version: u64,
}

/// The decoder of one kind of record, for reading the header.
pub(super) type Peek = fn(&[u8]) -> Result<Header, RecordError>;

/// The row of one account: the bytes served and the floor read from them.
#[derive(Debug, PartialEq, Eq)]
pub(super) struct StoredRecord {
    pub(super) record: Vec<u8>,
    pub(super) floor: u64,
    pub(super) format: RecordFormat,
}

/// The row of `account_id`, with its checks: the format is a format, the record
/// decodes and belongs to the account.
pub(super) fn read(
    connection: &Connection,
    table: RecordTable,
    account_id: &[u8; ACCOUNT_ID_BYTES],
    peek: Peek,
) -> Result<Option<StoredRecord>, RecordStoreError> {
    let row: Option<(Vec<u8>, i64)> = connection
        .query_row(
            &format!(
                "SELECT record, format FROM {} WHERE account_id = ?1",
                table.name()
            ),
            [account_id.as_slice()],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .optional()?;
    let Some((record, format)) = row else {
        return Ok(None);
    };
    let format = u8::try_from(format)
        .ok()
        .and_then(RecordFormat::new)
        .ok_or(RecordStoreError::CorruptRecord)?;
    let header = peek(&record).map_err(|_| RecordStoreError::CorruptRecord)?;
    if header.account_id != *account_id {
        return Err(RecordStoreError::CorruptRecord);
    }
    Ok(Some(StoredRecord {
        record,
        floor: header.version,
        format,
    }))
}

/// The stored bytes of `account_id`, unchanged (`FetchRecord`).
pub(super) fn fetch(
    connection: &Connection,
    table: RecordTable,
    account_id: &[u8; ACCOUNT_ID_BYTES],
) -> Result<Option<Vec<u8>>, RecordStoreError> {
    Ok(connection
        .query_row(
            &format!("SELECT record FROM {} WHERE account_id = ?1", table.name()),
            [account_id.as_slice()],
            |row| row.get(0),
        )
        .optional()?)
}

/// Inserts or replaces the row of `account_id`.
///
/// This is an upsert (`ON CONFLICT DO UPDATE`), never `INSERT OR REPLACE`: that
/// statement deletes the old row without firing the `AFTER DELETE` trigger of
/// `identity_docs` (`recursive_triggers` is off), which would skip freeing the
/// admitted place. `write_statement_tests` fails the build if any store uses it
/// (PS-390 review).
pub(super) fn write(
    connection: &Connection,
    table: RecordTable,
    account_id: &[u8; ACCOUNT_ID_BYTES],
    record: &[u8],
    format: RecordFormat,
) -> Result<(), RecordStoreError> {
    connection.execute(
        &format!(
            "INSERT INTO {} (account_id, record, format) VALUES (?1, ?2, ?3)
             ON CONFLICT (account_id) DO UPDATE SET
                 record = excluded.record, format = excluded.format",
            table.name()
        ),
        params![account_id.as_slice(), record, format.get()],
    )?;
    Ok(())
}

/// Deletes the row of `account_id`; whether there was one.
pub(super) fn delete(
    connection: &Connection,
    table: RecordTable,
    account_id: &[u8; ACCOUNT_ID_BYTES],
) -> Result<bool, RecordStoreError> {
    let deleted = connection.execute(
        &format!("DELETE FROM {} WHERE account_id = ?1", table.name()),
        [account_id.as_slice()],
    )?;
    Ok(deleted > 0)
}

/// The result of the floor checks (ADR 0014 sections 2.5 step 4 and 2.9).
#[derive(Debug)]
pub(super) enum FloorVerdict {
    /// Above the floor, or no record yet: verify the signatures and store,
    /// with this format.
    Above(RecordFormat),
    /// Settled without any signature work.
    Settled(RecordPublishOutcome),
}

/// The order of the checks, cheap before expensive: the format ratchet, then a
/// byte-identical retry, then the floor. Only a record above the floor is worth
/// a signature verification.
pub(super) fn check_floor(
    stored: Option<&StoredRecord>,
    record: &[u8],
    header: Header,
) -> FloorVerdict {
    let Some(stored) = stored else {
        return FloorVerdict::Above(RecordFormat::V1);
    };
    // The format of a received `IdentityDoc` or `Profile` is the one signing
    // domain that `pigeon-proto` has today; PS-261 replaces this with the
    // decoder that tells a `.v2` apart, and the ratchet is already the rule.
    let Some(format) = stored.format.ratchet(RecordFormat::V1) else {
        return FloorVerdict::Settled(RecordPublishOutcome::FormatRefused);
    };
    if record == stored.record.as_slice() {
        return FloorVerdict::Settled(RecordPublishOutcome::Identical {
            version: stored.floor,
        });
    }
    if header.version > stored.floor {
        FloorVerdict::Above(format)
    } else {
        FloorVerdict::Settled(RecordPublishOutcome::Stale {
            current: stored.floor,
        })
    }
}
