// SPDX-License-Identifier: AGPL-3.0-only
//! The import of one object. In this order: the lock that lets one import run, the files and
//! the row that a killed import left, the cap with the new row in one transaction, the blocks,
//! the proofs, the root in the row, the names of the files, the state held.

use std::{
    fs::File,
    io::{self, Read},
    path::Path,
};

use pigeon_crypto::object_blocks::{
    VerifiedManifest,
    build::{BlockTree, ObjectBuilder},
};
use pigeon_platform::profile_lock::{LockError, ProfileLock, lock_path};
use pigeon_proto::object_manifest::{BlockSize, ObjectRoot};

use super::{
    ImportError, ImportOrder, OBJECTS_DB_FILE, ObjectStore, ObjectStoreError, StoredObject,
    files::{self, UnfinishedFile, UnfinishedFiles},
};

/// Opens the regular file at `path`, not through a link, and gives its length.
pub(super) fn open_source(path: &Path) -> Result<(File, u64), ImportError> {
    files::open_regular(path)
        .map_err(ImportError::Read)?
        .ok_or(ImportError::NotAFile)
}

/// Stores exactly `object_len` bytes of `source`.
pub(super) fn run(
    store: &ObjectStore,
    order: &ImportOrder<'_>,
    source: &mut dyn Read,
    object_len: u64,
) -> Result<StoredObject, ImportError> {
    if object_len == 0 {
        return Err(ImportError::Empty);
    }
    let stored_bytes =
        super::stored_bytes(object_len, order.block_size).ok_or(ImportError::TooLong)?;
    let _lock = lock(&store.data_dir)?;
    clear(store)?;
    store.rows.reserve(order.network, stored_bytes, order.cap)?;
    let written = write(store, order, source, object_len);
    // The files and the row of a failed import go, and those of one whose object was held
    // already. What cannot go now is cleared by the next import, so the first reason counts.
    let _ = clear(store);
    Ok(StoredObject {
        root: written?,
        object_len,
        stored_bytes,
    })
}

/// Lets one import run on the data directory, in this process or another.
fn lock(data_dir: &Path) -> Result<ProfileLock, ImportError> {
    let database = data_dir.join(OBJECTS_DB_FILE);
    ProfileLock::acquire(&database).map_err(|refused| match refused {
        LockError::AlreadyHeld => ImportError::Busy,
        refused => ImportError::Store(ObjectStoreError::File {
            path: lock_path(&database),
            reason: io::Error::other(refused),
        }),
    })
}

/// Removes the files and the row of an import that did not end, the files first: a full disk
/// then has room for the change of the row. The caller holds the lock, so none of them is of a
/// live one.
fn clear(store: &ObjectStore) -> Result<(), ObjectStoreError> {
    UnfinishedFiles::delete_all(&store.data_dir)?;
    for (network, root) in store.rows.importing()? {
        for path in files::of_object(&store.data_dir, &network, &root) {
            files::delete(&path)?;
        }
    }
    store.rows.remove_importing()?;
    store.sweep().map(drop)
}

/// Writes the object and holds it, unless the network holds it already.
fn write(
    store: &ObjectStore,
    order: &ImportOrder<'_>,
    source: &mut dyn Read,
    object_len: u64,
) -> Result<ObjectRoot, ImportError> {
    let mut files = UnfinishedFiles::create(&store.data_dir, order.network)?;
    let (manifest, tree) = copy(source, object_len, order.block_size, &mut files.blocks)?;
    let slot_len = files::slot_len(manifest.manifest().block_count());
    for mut slot in (0..).map_while(|index| tree.proof(index)) {
        slot.resize(slot_len, 0);
        files.proofs.write(&slot)?;
    }
    if store.rows.set_root(order.network, &manifest)? {
        files.name(manifest.object_root())?;
        store.rows.hold()?;
    }
    Ok(*manifest.object_root())
}

/// Copies exactly `object_len` bytes into `blocks` and hashes them on the way.
fn copy(
    source: &mut dyn Read,
    object_len: u64,
    block_size: BlockSize,
    blocks: &mut UnfinishedFile,
) -> Result<(VerifiedManifest, BlockTree), ImportError> {
    let mut builder = ObjectBuilder::new(block_size);
    let mut buffer = vec![0; 1 << block_size.log2()];
    let mut left = object_len;
    while left > 0 {
        let len = usize::try_from(left).map_or(buffer.len(), |left| left.min(buffer.len()));
        let block = &mut buffer[..len];
        source.read_exact(block).map_err(|reason| {
            if reason.kind() == io::ErrorKind::UnexpectedEof {
                ImportError::LengthChanged
            } else {
                ImportError::Read(reason)
            }
        })?;
        // The blocks have the lengths of the format, so only their sum could be refused.
        builder.push(block).map_err(|_| ImportError::TooLong)?;
        blocks.write(block)?;
        left -= len as u64;
    }
    match source.read_exact(&mut [0]) {
        Ok(()) => Err(ImportError::LengthChanged),
        Err(reason) if reason.kind() == io::ErrorKind::UnexpectedEof => {
            builder.finish().map_err(|_| ImportError::Empty)
        }
        Err(reason) => Err(ImportError::Read(reason)),
    }
}
