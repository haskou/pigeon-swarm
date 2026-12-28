// SPDX-License-Identifier: AGPL-3.0-only
//! The rows of `objects.db`: one for each object of a network that is held or ordered, and one
//! for the import that runs, which has no root until every block was read. What a pull does with
//! its row is in [`pulls`].

use std::{io, path::Path, time::Duration};

use pigeon_crypto::object_blocks::VerifiedManifest;
use pigeon_platform::key_files::{NodeInstanceName, OwnerOnlyCreateError, create_owner_only_file};
use pigeon_proto::object_manifest::{ObjectManifest, ObjectRoot};
use rusqlite::{Connection, OpenFlags, Row, Transaction, TransactionBehavior, params, types::Type};

use super::{ImportError, ObjectStoreError, StoreCap, StoredObject};
use crate::storage_policy;

mod pulls;

pub(super) use pulls::{Claimed, Reserved};

/// How long a command or the node waits for a transaction of the other one.
const BUSY_TIMEOUT: Duration = Duration::from_secs(5);

/// `network` is the name of the instance. `turn` is never given twice: it is the order in which
/// the rows came, and it tells a row from a later one of the same object. The manifest and the
/// stored bytes come together, and a pull that failed keeps both for a new order.
const SCHEMA: &str = "
CREATE TABLE IF NOT EXISTS objects (
    turn INTEGER PRIMARY KEY AUTOINCREMENT,
    network TEXT NOT NULL,
    root BLOB CHECK (length(root) = 32),
    state TEXT NOT NULL CHECK (state IN ('ordered', 'pulling', 'failed', 'importing', 'held')),
    manifest BLOB,
    stored_bytes INTEGER NOT NULL CHECK (stored_bytes >= 0),
    peers TEXT,
    reason TEXT,
    UNIQUE (network, root),
    CHECK (state = 'importing' OR root IS NOT NULL),
    CHECK (state IN ('ordered', 'failed') OR (root IS NULL) = (manifest IS NULL)),
    CHECK ((stored_bytes > 0) = (state = 'importing' OR manifest IS NOT NULL)),
    CHECK ((peers IS NOT NULL) = (state IN ('ordered', 'pulling'))),
    CHECK ((reason IS NOT NULL) = (state = 'failed'))
) STRICT;";

/// One connection to the rows.
#[derive(Debug)]
pub(super) struct ObjectRows {
    connection: Connection,
}

impl ObjectRows {
    /// Opens the database at `path`, made owner-only when it is not there. It is not opened
    /// through a link.
    pub(super) fn open(path: &Path) -> Result<Self, ObjectStoreError> {
        match create_owner_only_file(path, b"") {
            Ok(()) | Err(OwnerOnlyCreateError::Exists { .. }) => {}
            Err(refused) => {
                return Err(ObjectStoreError::File {
                    path: path.to_owned(),
                    reason: io::Error::other(refused),
                });
            }
        }
        let connection = Connection::open_with_flags(
            path,
            OpenFlags::SQLITE_OPEN_READ_WRITE
                .union(OpenFlags::SQLITE_OPEN_NO_MUTEX)
                .union(OpenFlags::SQLITE_OPEN_NOFOLLOW),
        )?;
        connection.busy_timeout(BUSY_TIMEOUT)?;
        storage_policy::apply_policy(&connection)?;
        storage_policy::verify_policy(&connection)?;
        connection.execute_batch(SCHEMA)?;
        Ok(Self { connection })
    }

    /// A transaction that no other connection writes beside.
    fn begin(&self) -> Result<Transaction<'_>, ObjectStoreError> {
        Ok(Transaction::new_unchecked(
            &self.connection,
            TransactionBehavior::Immediate,
        )?)
    }

    /// The stored bytes of every row. A sum over 63 bits is an error of the database.
    pub(super) fn used_bytes(&self) -> Result<u64, ObjectStoreError> {
        Ok(self.connection.query_row(
            "SELECT coalesce(sum(stored_bytes), 0) FROM objects",
            [],
            |row| byte_count(row, 0),
        )?)
    }

    /// Writes the row of the import that begins, with the `needed` bytes of its object, when
    /// they fit under `cap` beside every other row.
    pub(super) fn reserve(
        &self,
        network: &NodeInstanceName,
        needed: u64,
        cap: StoreCap,
    ) -> Result<(), ImportError> {
        let transaction = self.begin()?;
        let free = cap.bytes().saturating_sub(self.used_bytes()?);
        if needed > free {
            return Err(ImportError::OverCap { needed, free });
        }
        // At most the largest cap, 2^60, so the sign stays.
        transaction
            .execute(
                "INSERT INTO objects (network, state, stored_bytes) VALUES (?1, 'importing', ?2)",
                params![network.as_str(), needed.cast_signed()],
            )
            .and_then(|_| transaction.commit())
            .map_err(ObjectStoreError::from)?;
        Ok(())
    }

    /// Writes the root and the manifest into the row of the import, in place of the row of a pull
    /// of the same object, which ends with it. `false`, and no change, when `network` holds the
    /// object already.
    pub(super) fn set_root(
        &self,
        network: &NodeInstanceName,
        manifest: &VerifiedManifest,
    ) -> Result<bool, ObjectStoreError> {
        let root = manifest.object_root().as_bytes();
        let transaction = self.begin()?;
        transaction.execute(
            "DELETE FROM objects WHERE network = ?1 AND root = ?2
             AND state IN ('ordered', 'pulling', 'failed')",
            params![network.as_str(), root],
        )?;
        let named = transaction.execute(
            "UPDATE objects SET root = ?2, manifest = ?3 WHERE state = 'importing'
             AND NOT EXISTS (SELECT 1 FROM objects WHERE network = ?1 AND root = ?2)",
            params![network.as_str(), root, manifest.manifest().encode()],
        )?;
        transaction.commit()?;
        Ok(named > 0)
    }

    /// The object of the import is whole on the disk: it is held from now on.
    pub(super) fn hold(&self) -> Result<(), ObjectStoreError> {
        self.connection.execute(
            "UPDATE objects SET state = 'held' WHERE state = 'importing'",
            [],
        )?;
        Ok(())
    }

    /// The object that the row of an import names, with its network. Its files may have their
    /// names already.
    pub(super) fn importing(
        &self,
    ) -> Result<Vec<(NodeInstanceName, ObjectRoot)>, ObjectStoreError> {
        let mut statement = self.connection.prepare(
            "SELECT network, root FROM objects WHERE state = 'importing' AND root IS NOT NULL",
        )?;
        let named = statement
            .query_map([], |row| {
                Ok((row.get::<_, String>(0)?, ObjectRoot::new(row.get(1)?)))
            })?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        // What is no name of an instance has no folder here.
        Ok(named
            .into_iter()
            .filter_map(|(network, root)| Some((NodeInstanceName::new(&network).ok()?, root)))
            .collect())
    }

    /// Deletes the row of an import that did not end.
    pub(super) fn remove_importing(&self) -> Result<(), ObjectStoreError> {
        self.connection
            .execute("DELETE FROM objects WHERE state = 'importing'", [])?;
        Ok(())
    }

    /// The held objects of `network`, by root.
    pub(super) fn held(
        &self,
        network: &NodeInstanceName,
    ) -> Result<Vec<StoredObject>, ObjectStoreError> {
        let mut statement = self.connection.prepare(
            "SELECT root, manifest, stored_bytes FROM objects
             WHERE network = ?1 AND state = 'held' ORDER BY root",
        )?;
        let held = statement.query_map([network.as_str()], |row| {
            let manifest: Vec<u8> = row.get(1)?;
            let manifest = ObjectManifest::decode(&manifest).map_err(|refused| {
                rusqlite::Error::FromSqlConversionFailure(1, Type::Blob, Box::new(refused))
            })?;
            Ok(StoredObject {
                root: ObjectRoot::new(row.get(0)?),
                object_len: manifest.object_len(),
                stored_bytes: byte_count(row, 2)?,
            })
        })?;
        Ok(held.collect::<rusqlite::Result<_>>()?)
    }

    /// The manifest of the object `root` that `network` holds, or `None`.
    pub(super) fn manifest(
        &self,
        network: &NodeInstanceName,
        root: &ObjectRoot,
    ) -> Result<Option<Vec<u8>>, ObjectStoreError> {
        let mut statement = self.connection.prepare_cached(
            "SELECT manifest FROM objects WHERE network = ?1 AND root = ?2 AND state = 'held'",
        )?;
        let mut rows = statement.query(params![network.as_str(), root.as_bytes()])?;
        Ok(rows.next()?.map(|row| row.get(0)).transpose()?)
    }

    /// Runs `work` in one transaction that saw no row for `root` in `network`, in any state, so
    /// no import writes one meanwhile. `None`, and no work, when there is a row.
    pub(super) fn while_absent<T>(
        &self,
        network: &NodeInstanceName,
        root: &ObjectRoot,
        work: impl FnOnce() -> Result<T, ObjectStoreError>,
    ) -> Result<Option<T>, ObjectStoreError> {
        let transaction = self.begin()?;
        let has_row: bool = transaction.query_row(
            "SELECT EXISTS (SELECT 1 FROM objects WHERE network = ?1 AND root = ?2)",
            params![network.as_str(), root.as_bytes()],
            |row| row.get(0),
        )?;
        if has_row {
            return Ok(None);
        }
        let done = work()?;
        transaction.commit()?;
        Ok(Some(done))
    }

    /// Deletes the row of the object `root` of `network`, held or ordered, however far its pull
    /// is. `false` when there is none. The row of an import stays: only its import ends it.
    pub(super) fn remove(
        &self,
        network: &NodeInstanceName,
        root: &ObjectRoot,
    ) -> Result<bool, ObjectStoreError> {
        let rows = self.connection.execute(
            "DELETE FROM objects WHERE network = ?1 AND root = ?2 AND state <> 'importing'",
            params![network.as_str(), root.as_bytes()],
        )?;
        Ok(rows > 0)
    }
}

/// The number of bytes in `column`, which is never negative.
fn byte_count(row: &Row<'_>, column: usize) -> rusqlite::Result<u64> {
    let value: i64 = row.get(column)?;
    u64::try_from(value).map_err(|_| rusqlite::Error::IntegralValueOutOfRange(column, value))
}
