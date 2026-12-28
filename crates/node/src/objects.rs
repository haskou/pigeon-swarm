// SPDX-License-Identifier: AGPL-3.0-only
//! The objects that the owner of the node stores from files or pulls from other nodes (ADR 0009
//! section 2.10): their rows, their files, and what other nodes get of them.
//!
//! An object belongs to one network. Its ciphertext is `objects/<instance>/<root>.blocks`, and
//! `<root>.proofs` beside it has one slot for each block. The stored bytes of all networks stay
//! under the cap of the owner.
//!
//! | row | what happens | next |
//! |---|---|---|
//! | none, failed | the owner orders a pull | ordered |
//! | ordered | a node gives the manifest, and the object fits under the cap | pulling, its bytes count |
//! | pulling | both files are whole, checked and synced | held |
//! | ordered, pulling | no node has the object or the rest of it, or the disk fails | failed |
//! | none | an import fits under the cap | importing, its bytes count |
//! | importing | both files are whole, synced and named | held |
//! | importing | an error, or the next import finds what a killed one left | no file, no row |
//! | any but importing | the owner removes the object | no row, then no file |

use std::{
    fs,
    io::{self, Read},
    path::{Path, PathBuf},
    sync::{Arc, Mutex, PoisonError},
};

use pigeon_platform::{data_dir::DataDirError, key_files::NodeInstanceName};
use pigeon_proto::object_manifest::{BlockSize, ObjectRoot};

use crate::storage_policy::StoragePolicyError;

mod behind;
mod budget;
mod driver;
mod files;
mod import;
mod links;
mod orders;
mod pull;
mod rows;
mod serve;
mod sink;
mod sources;
mod streams;
#[cfg(test)]
pub(crate) mod test_support;
mod verifier;

pub(crate) use behind::ThroughOthers;
pub(crate) use budget::ListedPeers;
pub use budget::{ServeLimits, ServeLimitsError, ServeSettings};
pub(crate) use links::{LinkWork, Meeting, PullLinks};
pub use orders::{
    MAX_PULL_PEERS, MAX_WAITING_PULLS, PullFailure, PullOrder, PullOrderError, PullPeers,
    PullPeersError, PullState,
};
pub use serve::ObjectServing;
pub(crate) use streams::ObjectStreams;
pub use verifier::Checked;

/// The database of the objects, in the data directory.
pub const OBJECTS_DB_FILE: &str = "objects.db";

/// The folder of the files, in the data directory: one folder in it for each network, with
/// the name of its instance.
pub const OBJECTS_FOLDER: &str = "objects";

/// The most stored bytes of all networks of the node, as its owner set it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct StoreCap(u64);

impl StoreCap {
    /// The least cap: 1 MiB.
    pub const MIN_BYTES: u64 = 1 << 20;
    /// The largest cap: 2^60 bytes, so a sum fits the signed 64 bits of `SQLite`.
    pub const MAX_BYTES: u64 = 1 << 60;

    /// The cap of `bytes`, or `None` outside [`Self::MIN_BYTES`] to [`Self::MAX_BYTES`].
    #[must_use]
    pub const fn new(bytes: u64) -> Option<Self> {
        if bytes >= Self::MIN_BYTES && bytes <= Self::MAX_BYTES {
            Some(Self(bytes))
        } else {
            None
        }
    }

    /// The cap in bytes.
    #[must_use]
    pub const fn bytes(self) -> u64 {
        self.0
    }
}

/// Where an import goes and what limits it.
#[derive(Clone, Copy, Debug)]
pub struct ImportOrder<'a> {
    /// The instance of the network that gets the object.
    pub network: &'a NodeInstanceName,
    /// The cap on the stored bytes of all networks.
    pub cap: StoreCap,
    /// The size of the blocks of the new object.
    pub block_size: BlockSize,
}

/// An object that the node holds whole.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct StoredObject {
    /// The root that names the object.
    pub root: ObjectRoot,
    /// The length of the object.
    pub object_len: u64,
    /// What it counts under the cap: its length and one slot for each block.
    pub stored_bytes: u64,
}

/// The store of the objects cannot be used.
#[derive(Debug, thiserror::Error)]
pub enum ObjectStoreError {
    /// The data directory or a folder of the objects is refused: a link, or open to others.
    #[error("a folder of the objects is refused")]
    Folder(#[from] DataDirError),
    /// A file of the store is refused or failed.
    #[error("cannot use {}", .path.display())]
    File {
        /// The file, or its folder when the name of the file is a root.
        path: PathBuf,
        /// What failed.
        #[source]
        reason: io::Error,
    },
    /// `SQLite` failed.
    #[error("cannot use the database of the objects")]
    Database(#[from] rusqlite::Error),
    /// The database does not keep the storage policy of the node.
    #[error("cannot use the database of the objects")]
    Policy(#[from] StoragePolicyError),
}

/// Why a file did not become an object. Nothing of it is kept.
#[derive(Debug, thiserror::Error)]
pub enum ImportError {
    /// The path names no regular file: a link, a pipe, a device or a folder.
    #[error("only a regular file can be stored, and not through a link")]
    NotAFile,
    /// The file has no byte.
    #[error("the file is empty")]
    Empty,
    /// The object does not fit under the cap. No block was read.
    #[error("the object needs {needed} bytes and the store cap leaves {free}")]
    OverCap {
        /// What the object counts.
        needed: u64,
        /// What the cap leaves beside every other object.
        free: u64,
    },
    /// What the object counts has no number of 64 bits. No block was read.
    #[error("the file is too long for an object")]
    TooLong,
    /// The file became shorter or longer while it was read.
    #[error("the file changed its length while it was read")]
    LengthChanged,
    /// Another import runs. Only one at a time does.
    #[error("another import runs on this data directory")]
    Busy,
    /// The file cannot be read.
    #[error("cannot read the file")]
    Read(#[source] io::Error),
    /// The store failed.
    #[error("cannot store the object")]
    Store(#[from] ObjectStoreError),
}

/// The bytes that an object of `object_len` bytes in blocks of `block_size` counts: its length
/// and one slot for each block. `None` when 64 bits do not hold the number.
#[must_use]
pub fn stored_bytes(object_len: u64, block_size: BlockSize) -> Option<u64> {
    let blocks = object_len.div_ceil(block_size.bytes());
    blocks
        .checked_mul(files::slot_len(blocks) as u64)?
        .checked_add(object_len)
}

/// The objects of one data directory. Several processes may have one open: a command of the
/// owner runs beside the node.
#[derive(Debug)]
pub struct ObjectStore {
    data_dir: PathBuf,
    rows: rows::ObjectRows,
}

impl ObjectStore {
    /// The store in the data directory `data_dir`, made when it is not there.
    ///
    /// # Errors
    /// [`ObjectStoreError`] naming what is refused or failed.
    pub fn open(data_dir: &Path) -> Result<Self, ObjectStoreError> {
        files::prepare_folder(data_dir)?;
        Ok(Self {
            data_dir: data_dir.to_owned(),
            rows: rows::ObjectRows::open(&data_dir.join(OBJECTS_DB_FILE))?,
        })
    }

    /// As [`Self::open`], for a caller that stores nothing: `None` when there is no store, and
    /// nothing is made.
    ///
    /// # Errors
    /// [`ObjectStoreError`] naming what is refused or failed.
    pub fn open_existing(data_dir: &Path) -> Result<Option<Self>, ObjectStoreError> {
        let path = data_dir.join(OBJECTS_DB_FILE);
        match fs::symlink_metadata(&path) {
            Ok(_) => Self::open(data_dir).map(Some),
            Err(reason) if reason.kind() == io::ErrorKind::NotFound => Ok(None),
            Err(reason) => Err(ObjectStoreError::File { path, reason }),
        }
    }

    /// Stores the regular file at `path`. It may run beside the node.
    ///
    /// # Errors
    /// [`ImportError`]; nothing of the file is then kept.
    pub fn import(
        &self,
        order: &ImportOrder<'_>,
        path: &Path,
    ) -> Result<StoredObject, ImportError> {
        let (mut file, object_len) = import::open_source(path)?;
        self.import_from(order, &mut file, object_len)
    }

    /// Stores what `source` gives, which must be exactly `object_len` bytes. The row with what
    /// the object counts is written before the first byte is read.
    ///
    /// # Errors
    /// As [`Self::import`].
    pub(crate) fn import_from(
        &self,
        order: &ImportOrder<'_>,
        source: &mut dyn Read,
        object_len: u64,
    ) -> Result<StoredObject, ImportError> {
        import::run(self, order, source, object_len)
    }

    /// The stored bytes of every object, held or not, over all networks.
    ///
    /// # Errors
    /// [`ObjectStoreError::Database`] when they cannot be read.
    #[cfg(test)]
    pub(crate) fn used_bytes(&self) -> Result<u64, ObjectStoreError> {
        self.rows.used_bytes()
    }

    /// The objects that the node holds for `network`, in the order of their roots.
    ///
    /// # Errors
    /// [`ObjectStoreError`] when they cannot be read.
    pub fn list(&self, network: &NodeInstanceName) -> Result<Vec<StoredObject>, ObjectStoreError> {
        self.rows.held(network)
    }

    /// Removes the object `root` from `network`: its row first, then its files. `false` when
    /// the network does not hold it.
    ///
    /// # Errors
    /// [`ObjectStoreError`] when the row or a file cannot be removed.
    pub fn remove(
        &self,
        network: &NodeInstanceName,
        root: &ObjectRoot,
    ) -> Result<bool, ObjectStoreError> {
        if !self.rows.remove(network, root)? {
            return Ok(false);
        }
        for path in files::of_object(&self.data_dir, network, root) {
            self.delete_without_row(network, root, &path)?;
        }
        Ok(true)
    }

    /// Deletes every file that has the name of a file of an object and no row, and returns how
    /// many went. The node does it at start. A file of an import that runs has its row before
    /// it has its name.
    ///
    /// # Errors
    /// [`ObjectStoreError`] when a folder, a row or a file fails.
    pub fn sweep(&self) -> Result<usize, ObjectStoreError> {
        let mut deleted = 0;
        for network in files::networks(&self.data_dir)? {
            for (path, root) in files::of_network(&self.data_dir, &network)? {
                deleted += usize::from(self.delete_without_row(&network, &root, &path)?);
            }
        }
        Ok(deleted)
    }

    /// Deletes the file `path` of the object `root` unless the object has a row, and tells
    /// whether it did. An import writes its row before it names a file, so it either waits for
    /// this or keeps its file.
    fn delete_without_row(
        &self,
        network: &NodeInstanceName,
        root: &ObjectRoot,
        path: &Path,
    ) -> Result<bool, ObjectStoreError> {
        let deleted = self
            .rows
            .while_absent(network, root, || files::delete(path))?;
        Ok(deleted == Some(true))
    }
}

/// Runs `work` with `store` on a thread that may wait for the disk.
async fn on_store<T: Send + 'static>(
    store: &Arc<Mutex<ObjectStore>>,
    work: impl FnOnce(&ObjectStore) -> Result<T, ObjectStoreError> + Send + 'static,
) -> Result<T, ObjectStoreError> {
    let store = Arc::clone(store);
    let work = move || work(&store.lock().unwrap_or_else(PoisonError::into_inner));
    let done = tokio::task::spawn_blocking(work).await;
    done.unwrap_or_else(|stopped| {
        Err(ObjectStoreError::File {
            path: OBJECTS_DB_FILE.into(),
            reason: stopped.into(),
        })
    })
}

/// What the node does with its objects before it listens: the sweep of a store that is there.
/// `None` when there is none, and nothing is made.
///
/// # Errors
/// As [`ObjectStore::open_existing`] and [`ObjectStore::sweep`]. The node does not start then.
pub fn sweep_at_start(data_dir: &Path) -> Result<Option<usize>, ObjectStoreError> {
    ObjectStore::open_existing(data_dir)?
        .map(|store| store.sweep())
        .transpose()
}

#[cfg(test)]
mod fault_tests;
#[cfg(test)]
mod tests;
