// SPDX-License-Identifier: AGPL-3.0-only
//! The folders and the files of the objects: their names, their making and what is deleted.
//! No name comes from a peer or from the name of a file of the owner.

use std::{
    fs::{self, File, Metadata, OpenOptions},
    io::{self, Write as _},
    os::unix::fs::MetadataExt as _,
    path::{Path, PathBuf},
};

use pigeon_crypto::hex;
use pigeon_platform::{
    data_dir,
    key_files::{NodeInstanceName, create_owner_only_file},
};
use pigeon_proto::object_manifest::{OBJECT_HASH_BYTES, ObjectManifest, ObjectRoot};

use super::{OBJECTS_FOLDER, ObjectStoreError};
use crate::config;

mod partial;

pub(super) use partial::PartialFiles;

/// The two files of an object end in one of these: the ciphertext and the proofs.
const KINDS: [&str; 2] = ["blocks", "proofs"];

/// One of the two files of an object.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum ObjectPart {
    /// The ciphertext.
    Blocks,
    /// One slot for the proof of each block.
    Proofs,
}

/// What the names of the files begin with while an import writes them. No root is written like
/// this, so the sweep takes neither.
const UNFINISHED: &str = "import";

/// The bytes of one slot of a proofs file: room for the longest proof of an object of `blocks`
/// blocks. A shorter proof stands at the start of its slot, and zeros fill the rest.
pub(super) const fn slot_len(blocks: u64) -> usize {
    OBJECT_HASH_BYTES * blocks.saturating_sub(1).bit_width() as usize
}

/// Where the slot of block `index` begins in the proofs of an object. It fits: an object has at
/// most 2^48 blocks, and a slot is shorter than one of them.
pub(super) fn proof_at(manifest: &ObjectManifest, index: u64) -> u64 {
    index * slot_len(manifest.block_count()) as u64
}

fn failed(path: &Path) -> impl FnOnce(io::Error) -> ObjectStoreError {
    let path = path.to_owned();
    move |reason| ObjectStoreError::File { path, reason }
}

/// Makes the folder of the objects in `data_dir`, or checks the one that is there.
pub(super) fn prepare_folder(data_dir: &Path) -> Result<(), ObjectStoreError> {
    prepare(&data_dir.join(OBJECTS_FOLDER))
}

fn prepare(folder: &Path) -> Result<(), ObjectStoreError> {
    data_dir::prepare(folder)?;
    data_dir::keep_new_folder(folder).map_err(failed(folder))
}

fn folder_of(data_dir: &Path, network: &NodeInstanceName) -> PathBuf {
    data_dir.join(OBJECTS_FOLDER).join(network.as_str())
}

/// The names in `folder`. A link in its place is refused: what is behind it is not ours.
fn names_in(folder: &Path) -> Result<Vec<String>, ObjectStoreError> {
    let read = || {
        if fs::symlink_metadata(folder)?.is_symlink() {
            return Err(io::ErrorKind::NotADirectory.into());
        }
        fs::read_dir(folder)?
            .map(|entry| Ok(entry?.file_name()))
            .collect::<io::Result<Vec<_>>>()
    };
    let names = read().map_err(failed(folder))?;
    Ok(names
        .into_iter()
        .filter_map(|name| name.into_string().ok())
        .collect())
}

/// The networks that have a folder of objects in `data_dir`. A folder with another name is not
/// one of them.
pub(super) fn networks(data_dir: &Path) -> Result<Vec<NodeInstanceName>, ObjectStoreError> {
    let names = names_in(&data_dir.join(OBJECTS_FOLDER))?;
    Ok(names
        .iter()
        .filter_map(|name| NodeInstanceName::new(name).ok())
        .collect())
}

/// Each file of an object in the folder of `network`, with the root that it names.
pub(super) fn of_network(
    data_dir: &Path,
    network: &NodeInstanceName,
) -> Result<Vec<(PathBuf, ObjectRoot)>, ObjectStoreError> {
    let folder = folder_of(data_dir, network);
    let names = names_in(&folder)?;
    Ok(names
        .iter()
        .filter_map(|name| Some((folder.join(name), root_in(name)?)))
        .collect())
}

fn root_in(name: &str) -> Option<ObjectRoot> {
    let (root, kind) = name.split_once('.')?;
    if KINDS.contains(&kind) {
        config::object_root(root).ok()
    } else {
        None
    }
}

/// The two files of the object `root` of `network`.
pub(super) fn of_object(
    data_dir: &Path,
    network: &NodeInstanceName,
    root: &ObjectRoot,
) -> [PathBuf; 2] {
    let folder = folder_of(data_dir, network);
    let root = hex::encode(root.as_bytes());
    KINDS.map(|kind| folder.join(format!("{root}.{kind}")))
}

/// Opens the regular file at `path`, not through a link, and gives its length. `None` when
/// something else has the name.
pub(super) fn open_regular(path: &Path) -> io::Result<Option<(File, u64)>> {
    open_regular_with(path, OpenOptions::new().read(true))
}

fn open_regular_with(path: &Path, options: &OpenOptions) -> io::Result<Option<(File, u64)>> {
    let named = fs::symlink_metadata(path)?;
    // Before the open, which would wait on a pipe.
    if !named.is_file() {
        return Ok(None);
    }
    let file = options.open(path)?;
    let opened = file.metadata()?;
    // The name may have got another file, or a link, between the two calls.
    Ok(is_same_file(&named, &opened).then_some((file, opened.len())))
}

fn is_same_file(named: &Metadata, opened: &Metadata) -> bool {
    (named.dev(), named.ino()) == (opened.dev(), opened.ino())
}

/// Deletes the file `path`, or the link in its place. `false` when it is not there. The error
/// names the folder and not the file, whose name is the root.
pub(super) fn delete(path: &Path) -> Result<bool, ObjectStoreError> {
    match fs::remove_file(path) {
        Ok(()) => Ok(true),
        Err(reason) if reason.kind() == io::ErrorKind::NotFound => Ok(false),
        Err(reason) => Err(failed(path.parent().unwrap_or(path))(reason)),
    }
}

/// Waits until the names in `folder` are on the disk.
fn sync_folder(folder: &Path) -> io::Result<()> {
    File::open(folder)?.sync_all()
}

/// The two files of the import that runs, under names that no object has.
pub(super) struct UnfinishedFiles {
    data_dir: PathBuf,
    network: NodeInstanceName,
    /// The ciphertext.
    pub(super) blocks: UnfinishedFile,
    /// The proofs.
    pub(super) proofs: UnfinishedFile,
}

/// One of the two files, open for writing.
pub(super) struct UnfinishedFile {
    path: PathBuf,
    file: File,
}

impl UnfinishedFiles {
    /// Makes both files in the folder of `network`, which is made when it is not there.
    pub(super) fn create(
        data_dir: &Path,
        network: &NodeInstanceName,
    ) -> Result<Self, ObjectStoreError> {
        let folder = folder_of(data_dir, network);
        prepare(&folder)?;
        let [blocks, proofs] = unfinished_in(&folder).map(UnfinishedFile::create);
        Ok(Self {
            data_dir: data_dir.to_owned(),
            network: network.clone(),
            blocks: blocks?,
            proofs: proofs?,
        })
    }

    /// Gives the files the names of the object `root`, in place of whatever has them. Their
    /// bytes and their names are on the disk when this returns.
    pub(super) fn name(self, root: &ObjectRoot) -> Result<(), ObjectStoreError> {
        let named = of_object(&self.data_dir, &self.network, root);
        for (from, to) in [self.blocks, self.proofs].into_iter().zip(&named) {
            from.file.sync_all().map_err(failed(&from.path))?;
            fs::rename(&from.path, to).map_err(failed(to))?;
        }
        let folder = folder_of(&self.data_dir, &self.network);
        sync_folder(&folder).map_err(failed(&folder))
    }

    /// Deletes what a killed or a failed import left in the folder of any network.
    pub(super) fn delete_all(data_dir: &Path) -> Result<(), ObjectStoreError> {
        for network in networks(data_dir)? {
            for path in unfinished_in(&folder_of(data_dir, &network)) {
                delete(&path)?;
            }
        }
        Ok(())
    }
}

impl UnfinishedFile {
    fn create(path: PathBuf) -> Result<Self, ObjectStoreError> {
        let created = create_owner_only_file(&path, b"")
            .map_err(io::Error::other)
            .and_then(|()| OpenOptions::new().write(true).open(&path));
        match created {
            Ok(file) => Ok(Self { path, file }),
            Err(reason) => Err(ObjectStoreError::File { path, reason }),
        }
    }

    /// Writes `bytes` after what the file has.
    pub(super) fn write(&mut self, bytes: &[u8]) -> Result<(), ObjectStoreError> {
        self.file.write_all(bytes).map_err(failed(&self.path))
    }
}

fn unfinished_in(folder: &Path) -> [PathBuf; 2] {
    KINDS.map(|kind| folder.join(format!("{UNFINISHED}.{kind}")))
}

#[cfg(test)]
mod open_tests;
