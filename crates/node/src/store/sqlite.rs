// SPDX-License-Identifier: AGPL-3.0-only
//! `SQLite` adapter: one database file, one connection, three responsibilities.
//!
//! [`SqliteMailboxStore`] implements the [`MailboxStore`](super::MailboxStore)
//! port in `blobs`, the
//! [`MailboxRegistry`](crate::registry::MailboxRegistry) port in `registry`
//! (its tables and the schema number are in `registry_schema`) and
//! the [`ConfirmState`](crate::mailbox_v1::replay::ConfirmState) port in
//! `confirm` (the floor and the confirmed set, ADR 0021 section 2.8). All three
//! share the connection opened here, so a blob write, a confirm and a
//! registration are serialized by the same lock and the same `SQLite` file.

mod admission_tokens;
mod blobs;
mod confirm;
mod known_keys;
mod registry;
mod registry_schema;
mod stand_in;

use std::{collections::HashMap, path::Path, sync::Mutex};

use pigeon_proto::mailbox_id::MailboxId;
use rusqlite::Connection;

use super::{MIN_MAILBOX_BYTES, StoreError, StoreLimits, mailbox_byte_cap_over};
use crate::{registry::prefix_share::PrefixShare, storage_policy};
pub use admission_tokens::{AdmissionTokenFile, REGISTRY_BUSY_TIMEOUT};
use known_keys::KnownKeys;
use registry::RegistryState;
use stand_in::StandInRecord;

/// The floor of the share of a mailbox that `open` enforces. The unit tests of
/// this crate build stores of a few dozen bytes, so there the floor is one
/// byte; the floor itself is tested through [`mailbox_byte_cap_over`] with its real
/// value and through `open` in the integration tests, which link the product
/// build.
const FLOOR_BYTES: u64 = if cfg!(test) { 1 } else { MIN_MAILBOX_BYTES };

/// `SQLite` store (file in the node's data directory).
#[derive(Debug)]
pub struct SqliteMailboxStore {
    limits: StoreLimits,
    /// Bytes one mailbox may hold, derived once when the store opened
    /// ([`mailbox_byte_cap_over`]).
    mailbox_byte_cap: u64,
    inner: Mutex<SqliteInner>,
    /// Decoded by a registry lookup that finds nothing (equal work, see
    /// [`stand_in`]).
    stand_in: StandInRecord,
    /// On the store of a private network and of the empty set (ADR 0038 section 2.2).
    known: Option<KnownKeys>,
}

/// State behind the lock: the connection and the byte totals that the quota
/// check reads on every write (kept in memory, restored on open). A total is
/// the bytes of the blobs plus [`CONFIRMED_ENTRY_BYTES`] per entry of the
/// confirmed set (ADR 0021 section 2.8, "Cap of the confirmed set"), so a
/// mailbox that confirms and refills stays within its own byte cap.
///
/// [`CONFIRMED_ENTRY_BYTES`]: crate::mailbox_v1::replay::CONFIRMED_ENTRY_BYTES
///
/// Both totals are read and changed only under this lock, which `put` holds
/// across its transaction, and only after the transaction committed, so a
/// refused or failed write counts nothing. The per-mailbox sum is kept here
/// because `SUM(len)` over a full mailbox is not served by an index and cost
/// 41 times the blob count in the measurement of ADR 0021 section 2.14. A second
/// process writing the same file is not seen until the store reopens, as with
/// `total_bytes`.
///
/// The registered-mailbox count is kept here too, but it *does* see a second
/// process: it is read again when `PRAGMA data_version` says another connection
/// committed (`RegisteredCount`), because the quota must hold across handles.
#[derive(Debug)]
struct SqliteInner {
    conn: Connection,
    total_bytes: u64,
    /// Bytes of the mailboxes that hold blobs; at most the held mailboxes,
    /// because a `Put` reaches the store only for a registered one.
    mailbox_bytes: HashMap<MailboxId, u64>,
    /// What `Register` keeps in memory: the count, the commit buckets and the share.
    registry: RegistryState,
}

impl SqliteMailboxStore {
    /// Bytes one mailbox may hold: the total over the larger of the mailboxes
    /// held at start and `--max-mailboxes` (spec section 4.5, "Mailbox byte
    /// share"). Fixed for the life of the store.
    #[must_use]
    pub const fn mailbox_byte_cap(&self) -> u64 {
        self.mailbox_byte_cap
    }

    /// Opens (and creates, if needed) the database at `path`.
    ///
    /// Applies the storage policy of [`crate::storage_policy`] (`secure_delete`
    /// on, rollback journal and no WAL, `synchronous = FULL`, temporary files
    /// in memory) and reads it back: a database of this schema left in WAL mode
    /// is switched to the rollback journal. A database of any other schema is
    /// refused before that, and left as it is. A second handle (another
    /// process) can open the file for inspection; writes are serialized by
    /// `SQLite`'s lock.
    ///
    /// It also derives the byte cap of a mailbox from the mailboxes the file
    /// already holds and refuses to open when that share is below
    /// [`MIN_MAILBOX_BYTES`]; the error names the flag to change.
    ///
    /// # Errors
    /// [`StoreError`] when the file cannot be opened or initialized, when
    /// the storage policy did not take hold (for example a second process
    /// keeps the file in WAL mode), or when the total leaves a mailbox less
    /// than the floor.
    pub fn open(path: &Path, limits: StoreLimits) -> Result<Self, StoreError> {
        let conn = Connection::open(path)?;
        Self::init(conn, limits, FLOOR_BYTES)
    }

    /// [`Self::open`] for a store whose network is not told to a stranger: it keeps the
    /// registrations and the token hashes in memory too, and a request that shows no key
    /// and no live token of the network is refused from there, whatever the file does
    /// meanwhile (ADR 0038 section 2.2).
    ///
    /// The file must have no other writer of registrations and no new token while the
    /// store is open. A token that is revoked meanwhile is refused by the file.
    ///
    /// # Errors
    /// As [`Self::open`], and when a registration or a token in the file is not in
    /// canonical form.
    pub fn open_unlisted(path: &Path, limits: StoreLimits) -> Result<Self, StoreError> {
        let mut store = Self::open(path, limits)?;
        let known = KnownKeys::read(&super::lock(&store.inner).conn, limits.mailbox_slots)?;
        store.known = Some(known);
        Ok(store)
    }

    fn init(mut conn: Connection, limits: StoreLimits, floor: u64) -> Result<Self, StoreError> {
        conn.busy_timeout(std::time::Duration::from_secs(5))?;
        // Before the first write (journal mode, tables): a database this node
        // does not know is refused as it is, not changed first.
        registry_schema::refuse_unknown_schema(&conn)?;
        // Applied and read back before the first write, so no page of this
        // database is ever written under another policy.
        storage_policy::apply_policy(&conn)?;
        storage_policy::verify_policy(&conn)?;
        // Creates the registry tables of a new file; the blob and confirm
        // tables follow. All of it runs before the byte total is read.
        create_tables(&mut conn)?;
        let mut stored = blobs::stored_bytes(&conn)?;
        // The confirmed set counts with the same formula a confirm keeps it by,
        // so the share check below and the quota see what a mailbox holds.
        confirm::add_set_bytes(&conn, &mut stored)?;
        // The first `current` of a new count reads `data_version` and then counts.
        let mut registry = RegistryState::default();
        let held = registry.registered.current(&conn)?;
        registry.share = PrefixShare::after_restart(held);
        let stored_per_mailbox: Vec<u64> = stored.per_mailbox.values().copied().collect();
        let mailbox_byte_cap = mailbox_byte_cap_over(
            limits.max_total_bytes,
            held,
            limits.mailbox_slots,
            floor,
            &stored_per_mailbox,
        )?;
        Ok(Self {
            limits,
            mailbox_byte_cap,
            inner: Mutex::new(SqliteInner {
                conn,
                total_bytes: stored.total,
                mailbox_bytes: stored.per_mailbox,
                registry,
            }),
            stand_in: StandInRecord::new()?,
            known: None,
        })
    }
}

/// Makes the tables of the schema where they are missing.
fn create_tables(conn: &mut Connection) -> Result<(), StoreError> {
    registry_schema::prepare(conn)?;
    conn.execute_batch(blobs::SCHEMA)?;
    conn.execute_batch(confirm::SCHEMA)?;
    Ok(())
}

/// The empty tables of the store, in memory: what a file is compared with.
///
/// # Errors
/// [`StoreError`] when `SQLite` cannot make them.
pub(crate) fn empty_tables() -> Result<Connection, StoreError> {
    let mut conn = Connection::open_in_memory()?;
    create_tables(&mut conn)?;
    Ok(conn)
}

#[cfg(test)]
mod policy_tests;

#[cfg(test)]
mod tests {
    use super::*;
    use crate::store::{
        MailboxStore as _, PutOutcome,
        tests::{LIMITS, id, put},
    };

    /// A store on a fresh database in a temporary directory, which lives as
    /// long as the returned guard.
    pub(super) fn sqlite() -> (tempfile::TempDir, SqliteMailboxStore) {
        let dir = tempfile::tempdir().unwrap();
        let store = SqliteMailboxStore::open(&dir.path().join("mailboxes.db"), LIMITS).unwrap();
        (dir, store)
    }

    #[test]
    fn sqlite_store_can_be_read_by_a_second_handle_while_open() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("mailboxes.db");
        let writer = SqliteMailboxStore::open(&path, LIMITS).unwrap();
        let reader = SqliteMailboxStore::open(&path, LIMITS).unwrap();
        assert_eq!(put(&writer, &id(1), b"hello"), PutOutcome::Stored);
        assert_eq!(
            reader.get(&id(1), 10, 1000).unwrap(),
            vec![b"hello".to_vec()]
        );
    }
}
