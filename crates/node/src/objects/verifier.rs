// SPDX-License-Identifier: AGPL-3.0-only
//! The check of the blocks that a node receives, for the block protocol.

use pigeon_crypto::object_blocks::{RangeVerifier, VerifiedManifest};
use pigeon_net::blocks::BlockVerifier;
use pigeon_proto::object_manifest::ObjectManifest;

/// Checks each block of the object of a verified manifest with its proof (ADR 0009 section
/// 2.1).
#[derive(Clone, Debug)]
pub struct Checked(pub VerifiedManifest);

impl BlockVerifier for Checked {
    type Range = RangeVerifier;

    fn manifest(&self) -> &ObjectManifest {
        self.0.manifest()
    }

    fn range(&self, first: u64, count: u64) -> Option<RangeVerifier> {
        self.0.range(first, count).ok()
    }

    fn accept(&self, range: &mut RangeVerifier, proof: &[u8], block: &[u8]) -> bool {
        range.accept(proof, block).is_ok()
    }
}
