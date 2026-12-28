// SPDX-License-Identifier: AGPL-3.0-only
//! A node that holds one object, the way to it, and what a reader keeps.

use std::{
    collections::BTreeMap,
    convert::Infallible,
    future::{Future, ready},
    io,
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
};

use libp2p::PeerId;
use pigeon_crypto::object_blocks::{
    RangeVerifier, VerifiedManifest,
    build::{BlockTree, ObjectBuilder},
};
use pigeon_net::{
    blocks::{
        BlockProvider, BlockSink, BlockSource, BlockVerifier, ReceivedBlock, Refusal, ServedObject,
        serve,
    },
    bulk::OpenFailure,
};
use pigeon_proto::{
    block_protocol::BlockRequest,
    object_manifest::{BlockSize, OBJECT_HASH_BYTES, ObjectManifest},
};

use super::pipe::{Pipe, pipe};

/// The byte that a node changed in what it holds.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Change {
    /// A byte of this block.
    Block(u64),
    /// A byte of the proof of this block.
    Proof(u64),
    /// The byte of the object length that holds its whole blocks.
    Manifest,
}

/// The place of that byte: the length is at 2 to 9, big-endian.
const LENGTH_BYTE: usize = 7;

/// An object with its manifest and its tree, both made by the product.
pub(super) struct Holder {
    manifest: VerifiedManifest,
    tree: BlockTree,
    blocks: Vec<Vec<u8>>,
    /// The manifest that the node serves by.
    says: ObjectManifest,
    change: Option<Change>,
    requests: AtomicUsize,
    served: AtomicUsize,
}

impl Holder {
    pub(super) fn of(object: &[u8], block_size: BlockSize) -> Self {
        let mut builder = ObjectBuilder::new(block_size);
        let size = usize::try_from(block_size.bytes()).expect("a block in memory");
        let blocks: Vec<Vec<u8>> = object.chunks(size).map(<[u8]>::to_vec).collect();
        for block in &blocks {
            builder.push(block).expect("a block of the object");
        }
        let (manifest, tree) = builder.finish().expect("an object");
        Self {
            says: *manifest.manifest(),
            manifest,
            tree,
            blocks,
            change: None,
            requests: AtomicUsize::new(0),
            served: AtomicUsize::new(0),
        }
    }

    /// The same node with one changed byte.
    pub(super) fn with(mut self, change: Change) -> Self {
        if change == Change::Manifest {
            let mut bytes = self.says.encode();
            bytes[LENGTH_BYTE] = 0;
            self.says = ObjectManifest::decode(&bytes).expect("another manifest");
        }
        self.change = Some(change);
        self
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

    fn is_changed(&self, change: Change) -> bool {
        self.change == Some(change)
    }
}

/// The way to one node: every stream is served by the product in a task.
pub(super) struct Holding {
    holder: Arc<Holder>,
    peer: PeerId,
}

impl Holding {
    pub(super) const fn new(holder: Arc<Holder>, peer: PeerId) -> Self {
        Self { holder, peer }
    }

    pub(super) fn holder(&self) -> &Holder {
        &self.holder
    }
}

impl BlockSource for Holding {
    type Stream = Pipe;

    fn peer(&self) -> PeerId {
        self.peer
    }

    fn streams(&self) -> usize {
        4
    }

    fn open(&self) -> impl Future<Output = Result<Pipe, OpenFailure>> + Send {
        let (asking, serving) = pipe();
        let provider = Shelf(Arc::clone(&self.holder));
        // How it ends is what the tests of the block protocol check.
        tokio::spawn(async move { serve(serving, &provider).await });
        ready(Ok(asking))
    }
}

/// The provider of a node.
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

impl Lent {
    fn block(&self, index: u64) -> Option<&Vec<u8>> {
        self.0.blocks.get(usize::try_from(index).ok()?)
    }
}

impl ServedObject for Lent {
    fn manifest(&self) -> &ObjectManifest {
        &self.0.says
    }

    fn stored_len(&mut self, index: u64) -> impl Future<Output = Result<u64, Refusal>> + Send {
        self.0.served.fetch_add(1, Ordering::AcqRel);
        let len = self.block(index).map(|block| block.len() as u64);
        ready(len.ok_or(Refusal::Unavailable))
    }

    fn proof(&mut self, index: u64) -> impl Future<Output = Result<Vec<u8>, Refusal>> + Send {
        let mut proof = self.0.tree.proof(index);
        if self.0.is_changed(Change::Proof(index)) {
            let last = proof.as_mut().and_then(|proof| proof.last_mut());
            *last.expect("a proof with a byte") ^= 1;
        }
        ready(proof.ok_or(Refusal::Unavailable))
    }

    fn read(
        &mut self,
        index: u64,
        offset: u64,
        buffer: &mut [u8],
    ) -> impl Future<Output = io::Result<usize>> + Send {
        let from = usize::try_from(offset).expect("an offset in memory");
        let block = self.block(index).expect("a block that is held");
        let count = buffer.len().min(block.len() - from);
        buffer[..count].copy_from_slice(&block[from..from + count]);
        if self.0.is_changed(Change::Block(index)) && offset == 0 {
            buffer[0] ^= 1;
        }
        ready(Ok(count))
    }
}

/// The verifier of the block protocol over the real check.
pub(crate) struct Checked(pub(crate) VerifiedManifest);

impl BlockVerifier for Checked {
    type Range = RangeVerifier;

    fn manifest(&self) -> &ObjectManifest {
        self.0.manifest()
    }

    fn range(&self, first: u64, count: u64) -> Option<RangeVerifier> {
        self.0.range(first, count).ok()
    }

    fn accept(
        &self,
        range: &mut RangeVerifier,
        proof: &[u8],
        block: &[u8],
    ) -> Option<[u8; OBJECT_HASH_BYTES]> {
        let verified = range.accept(proof, block).ok()?;
        Some(*verified.leaf_hash())
    }
}

/// A block as the reader keeps it.
pub(super) struct KeptBlock {
    pub(super) bytes: Vec<u8>,
    pub(super) is_last: bool,
    pub(super) leaf_hash: [u8; OBJECT_HASH_BYTES],
}

/// The blocks that a reader has, by their index.
#[derive(Default)]
pub(super) struct Kept(BTreeMap<u64, KeptBlock>);

impl Kept {
    pub(super) const fn blocks(&self) -> &BTreeMap<u64, KeptBlock> {
        &self.0
    }

    /// The blocks in their order.
    pub(super) fn object(&self) -> Vec<u8> {
        let blocks = self.0.values().map(|block| &block.bytes[..]);
        blocks.collect::<Vec<_>>().concat()
    }
}

impl BlockSink for Kept {
    type Error = Infallible;

    fn keep(
        &mut self,
        block: ReceivedBlock,
    ) -> impl Future<Output = Result<(), Infallible>> + Send {
        let (index, is_last) = (block.index(), block.is_last());
        let leaf_hash = *block.leaf_hash();
        let bytes = block.into_bytes();
        let kept = KeptBlock {
            bytes,
            is_last,
            leaf_hash,
        };
        assert!(self.0.insert(index, kept).is_none(), "{index} came twice");
        ready(Ok(()))
    }
}
