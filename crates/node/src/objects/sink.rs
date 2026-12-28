// SPDX-License-Identifier: AGPL-3.0-only
//! Where the blocks of a pull go: the two files of the object, each block before its proof.

use std::{fs::File, io, os::unix::fs::FileExt as _, sync::Arc};

use pigeon_net::blocks::{BlockSink, ReceivedBlock};
use pigeon_proto::object_manifest::ObjectManifest;

use super::{
    files::{self, PartialFiles},
    serve::{ObjectPart, proof_at},
};

/// The writes of a pull. Each call works on the disk, on a thread that may wait.
pub(crate) trait PullDisk: Send + Sync + 'static {
    /// Writes all of `bytes` at byte `at` of `file`, which is the `part` of an object.
    fn write(&self, part: ObjectPart, file: &File, bytes: &[u8], at: u64) -> io::Result<()>;

    /// Waits until what was written to `file` is on the disk.
    fn sync(&self, part: ObjectPart, file: &File) -> io::Result<()>;
}

/// The disk of the node.
#[derive(Clone, Copy, Debug)]
pub(crate) struct NodeDisk;

impl PullDisk for NodeDisk {
    fn write(&self, _: ObjectPart, file: &File, bytes: &[u8], at: u64) -> io::Result<()> {
        file.write_all_at(bytes, at)
    }

    fn sync(&self, _: ObjectPart, file: &File) -> io::Result<()> {
        file.sync_all()
    }
}

/// The files of one pull, written on a thread that may wait for the disk.
pub(super) struct FileSink {
    pub(super) files: Arc<PartialFiles>,
    pub(super) disk: Arc<dyn PullDisk>,
    pub(super) manifest: ObjectManifest,
}

impl BlockSink for FileSink {
    type Error = io::Error;

    /// Writes the block, then its proof in a slot that zeros fill up. A stop between the two
    /// leaves an empty slot, so the block counts as missing.
    async fn keep(&mut self, block: ReceivedBlock) -> io::Result<()> {
        let (files, disk, manifest) = (
            Arc::clone(&self.files),
            Arc::clone(&self.disk),
            self.manifest,
        );
        let write = move || {
            let index = block.index();
            let at = index * manifest.block_size().bytes();
            disk.write(ObjectPart::Blocks, &files.blocks, block.bytes(), at)?;
            let mut slot = block.proof().to_vec();
            slot.resize(files::slot_len(manifest.block_count()), 0);
            let at = proof_at(&manifest, index);
            disk.write(ObjectPart::Proofs, &files.proofs, &slot, at)
        };
        tokio::task::spawn_blocking(write).await?
    }
}

impl FileSink {
    /// Waits until both files and their names are on the disk.
    pub(super) async fn sync(self) -> io::Result<()> {
        let sync = move || {
            self.disk.sync(ObjectPart::Blocks, &self.files.blocks)?;
            self.disk.sync(ObjectPart::Proofs, &self.files.proofs)?;
            self.files.sync_names()
        };
        tokio::task::spawn_blocking(sync).await?
    }
}

#[cfg(test)]
mod tests;
