// SPDX-License-Identifier: AGPL-3.0-only
//! What the files of a pull have already. Each block that has a proof is read and checked again,
//! so a pull that goes on trusts nothing that it finds on the disk.

use std::{io, ops::Range, os::unix::fs::FileExt as _, sync::Arc};

use pigeon_crypto::object_blocks::VerifiedManifest;
use pigeon_proto::{block_protocol::MAX_RANGE_BYTES, object_manifest::BlockSize};

use crate::objects::{
    files::{self, PartialFiles},
    serve::proof_at,
};

/// The blocks that one step looks at.
fn blocks_of_a_step(block_size: BlockSize) -> u64 {
    (MAX_RANGE_BYTES / block_size.bytes()).max(1)
}

/// The blocks that are not in `files`, as intervals in their order. Each step reads at most
/// [`MAX_RANGE_BYTES`] of blocks on a thread that may wait, so whoever drops this waits for no
/// more than one step.
pub(super) async fn missing_blocks(
    files: &Arc<PartialFiles>,
    manifest: &VerifiedManifest,
) -> io::Result<Vec<Range<u64>>> {
    let end = manifest.manifest().block_count();
    let per_step = blocks_of_a_step(manifest.manifest().block_size());
    let mut missing: Vec<Range<u64>> = Vec::new();
    for step in 0..end.div_ceil(per_step) {
        let first = step * per_step;
        let blocks = first..end.min(first + per_step);
        let (files, manifest) = (Arc::clone(files), manifest.clone());
        let look = move || missing_in(&files, &manifest, blocks);
        for index in tokio::task::spawn_blocking(look).await?? {
            match missing.last_mut() {
                Some(last) if last.end == index => last.end += 1,
                _ => missing.push(index..index + 1),
            }
        }
    }
    Ok(missing)
}

/// The numbers of `blocks` that `files` does not have.
fn missing_in(
    files: &PartialFiles,
    manifest: &VerifiedManifest,
    blocks: Range<u64>,
) -> io::Result<Vec<u64>> {
    let layout = manifest.manifest();
    let mut slot = vec![0; files::slot_len(layout.block_count())];
    let mut block = Vec::new();
    let mut missing = Vec::new();
    for index in blocks {
        files
            .proofs
            .read_exact_at(&mut slot, proof_at(layout, index))?;
        // The only block of an object has no proof, so nothing but its hash tells whether it is
        // there.
        let has_proof = slot.is_empty() || slot.iter().any(|byte| *byte != 0);
        let is_kept = has_proof && {
            let len = usize::try_from(layout.block_len(index)).map_err(io::Error::other)?;
            block.resize(len, 0);
            let at = index * layout.block_size().bytes();
            files.blocks.read_exact_at(&mut block, at)?;
            let proof = &slot[..layout.proof_len(index)];
            let check = manifest.range(index, 1);
            check.is_ok_and(|mut check| check.accept(proof, &block).is_ok())
        };
        if !is_kept {
            missing.push(index);
        }
    }
    Ok(missing)
}

#[cfg(test)]
mod tests;
