// SPDX-License-Identifier: AGPL-3.0-only
//! The two files of an object that a pull writes. They have the names of the object from the
//! start and its whole length, so what an earlier run wrote is found at its place.

use std::{
    fs::{File, OpenOptions},
    io,
    path::{Path, PathBuf},
};

use pigeon_platform::key_files::{NodeInstanceName, OwnerOnlyCreateError, create_owner_only_file};
use pigeon_proto::object_manifest::{ObjectManifest, ObjectRoot};

use super::{failed, folder_of, of_object, open_regular_with, prepare, sync_folder};
use crate::objects::{ObjectStoreError, serve::proof_at};

/// Both files, open to read and write. An error names the folder and never a file, whose name is
/// the root.
#[derive(Debug)]
pub(in crate::objects) struct PartialFiles {
    folder: PathBuf,
    /// The ciphertext.
    pub(in crate::objects) blocks: File,
    /// The proofs.
    pub(in crate::objects) proofs: File,
}

impl PartialFiles {
    /// Opens the files of the object `root` of `network`, or makes them, with the length that
    /// follows from `manifest`. What is new in them is zeros.
    pub(in crate::objects) fn open(
        data_dir: &Path,
        network: &NodeInstanceName,
        root: &ObjectRoot,
        manifest: &ObjectManifest,
    ) -> Result<Self, ObjectStoreError> {
        let folder = folder_of(data_dir, network);
        prepare(&folder)?;
        let lengths = [
            manifest.object_len(),
            proof_at(manifest, manifest.block_count()),
        ];
        let [blocks, proofs] = of_object(data_dir, network, root);
        let open = |path: &Path, len| open_or_make(path, len).map_err(failed(&folder));
        let (blocks, proofs) = (open(&blocks, lengths[0])?, open(&proofs, lengths[1])?);
        Ok(Self {
            folder,
            blocks,
            proofs,
        })
    }

    /// Waits until the names of the files are on the disk.
    pub(in crate::objects) fn sync_names(&self) -> io::Result<()> {
        sync_folder(&self.folder)
    }
}

/// The regular file at `path` with exactly `len` bytes, made for the owner alone when it is not
/// there. A link in its place is refused.
fn open_or_make(path: &Path, len: u64) -> io::Result<File> {
    match create_owner_only_file(path, b"") {
        Ok(()) | Err(OwnerOnlyCreateError::Exists { .. }) => {}
        // Its own text has the path.
        Err(OwnerOnlyCreateError::Create { source, .. }) => return Err(source),
        Err(_) => return Err(io::ErrorKind::Unsupported.into()),
    }
    let opened = open_regular_with(path, OpenOptions::new().read(true).write(true))?;
    let (file, _) = opened.ok_or(io::ErrorKind::InvalidInput)?;
    file.set_len(len)?;
    Ok(file)
}

#[cfg(test)]
mod tests;
