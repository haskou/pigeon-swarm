// SPDX-License-Identifier: AGPL-3.0-only
//! A node that holds one object.

use std::{
    future::{Future, ready},
    io,
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
};

use pigeon_crypto::object_blocks::{
    VerifiedManifest,
    build::{BlockTree, ObjectBuilder},
};
use pigeon_net::blocks::{BlockProvider, Refusal, ServedObject};
use pigeon_proto::{
    block_protocol::BlockRequest,
    object_manifest::{BlockSize, ObjectManifest},
};

use crate::objects::test_support::BLOCK;

/// An object with its manifest and its tree, both made by the product.
pub(super) struct Holder {
    object: Vec<u8>,
    manifest: VerifiedManifest,
    tree: BlockTree,
    requests: AtomicUsize,
    served: AtomicUsize,
}

impl Holder {
    pub(super) fn of(object: &[u8]) -> Self {
        let mut builder = ObjectBuilder::new(BlockSize::MIN);
        for block in object.chunks(BLOCK) {
            builder.push(block).unwrap();
        }
        let (manifest, tree) = builder.finish().unwrap();
        Self {
            object: object.to_vec(),
            manifest,
            tree,
            requests: AtomicUsize::new(0),
            served: AtomicUsize::new(0),
        }
    }

    pub(super) const fn manifest(&self) -> &VerifiedManifest {
        &self.manifest
    }

    pub(super) const fn tree(&self) -> &BlockTree {
        &self.tree
    }

    /// The requests that it got.
    pub(super) fn requests(&self) -> usize {
        self.requests.load(Ordering::Acquire)
    }

    /// The blocks that it started to serve.
    pub(super) fn served(&self) -> usize {
        self.served.load(Ordering::Acquire)
    }
}

/// The provider of the node.
pub(super) struct Shelf(pub(super) Arc<Holder>);

impl BlockProvider for Shelf {
    type Object = Lent;

    fn admit(&self, request: &BlockRequest) -> impl Future<Output = Result<Lent, Refusal>> + Send {
        self.0.requests.fetch_add(1, Ordering::AcqRel);
        let is_held = request.object() == self.0.manifest.object_root();
        let lent = is_held.then(|| Lent(Arc::clone(&self.0)));
        ready(lent.ok_or(Refusal::Unavailable))
    }
}

/// The object during one answer.
pub(super) struct Lent(Arc<Holder>);

impl ServedObject for Lent {
    fn manifest(&self) -> &ObjectManifest {
        self.0.manifest.manifest()
    }

    fn stored_len(&mut self, index: u64) -> impl Future<Output = Result<u64, Refusal>> + Send {
        self.0.served.fetch_add(1, Ordering::AcqRel);
        ready(Ok(self.manifest().block_len(index)))
    }

    fn proof(&mut self, index: u64) -> impl Future<Output = Result<Vec<u8>, Refusal>> + Send {
        ready(self.0.tree.proof(index).ok_or(Refusal::Unavailable))
    }

    fn read(
        &mut self,
        index: u64,
        offset: u64,
        buffer: &mut [u8],
    ) -> impl Future<Output = io::Result<usize>> + Send {
        let block = usize::try_from(index).unwrap();
        let block = self.0.object.chunks(BLOCK).nth(block).unwrap();
        let rest = &block[usize::try_from(offset).unwrap()..];
        let count = buffer.len().min(rest.len());
        buffer[..count].copy_from_slice(&rest[..count]);
        ready(Ok(count))
    }
}
