// SPDX-License-Identifier: AGPL-3.0-only
//! The nodes that a pull asks. They serve with the product code of the block protocol.

use std::{
    future::{Future, pending, ready},
    io,
    num::NonZeroU64,
    sync::{Arc, Mutex, PoisonError},
};

use libp2p::PeerId;
use pigeon_net::{
    blocks::{BlockProvider, BlockSource, Refusal, ServedObject, serve},
    bulk::OpenFailure,
};
use pigeon_proto::{
    block_protocol::BlockRequest,
    object_manifest::{BlockSize, ObjectManifest, ObjectRoot, TreeRoot},
};

use super::{
    holder::{Holder, Lent, Shelf},
    pipe::{Pipe, pipe},
    support::peer,
};

/// The way to the node `name`, every stream of which `open` makes.
pub(super) struct Way {
    peer: PeerId,
    open: Box<dyn Fn() -> Pipe + Send + Sync>,
}

impl Way {
    /// The way to a node that serves from `provider`.
    pub(super) fn to<P>(name: u8, provider: &Arc<P>) -> Self
    where
        P: BlockProvider + Send + 'static,
    {
        let provider = Arc::clone(provider);
        let open = move || {
            let (asking, serving) = pipe();
            let provider = Arc::clone(&provider);
            // How it ends is what the tests of the block protocol check.
            tokio::spawn(async move { serve(serving, &*provider).await });
            asking
        };
        Self {
            peer: peer(name),
            open: Box::new(open),
        }
    }

    /// The way to a node that holds the object of `holder`.
    pub(super) fn to_holder(name: u8, holder: &Arc<Holder>) -> Self {
        Self::to(name, &Arc::new(Shelf(Arc::clone(holder))))
    }
}

impl BlockSource for Way {
    type Stream = Pipe;

    fn peer(&self) -> PeerId {
        self.peer
    }

    fn streams(&self) -> usize {
        4
    }

    fn open(&self) -> impl Future<Output = Result<Pipe, OpenFailure>> + Send {
        ready(Ok((self.open)()))
    }
}

/// A node that says this manifest for this root and gives no block.
pub(super) struct Says {
    root: ObjectRoot,
    manifest: ObjectManifest,
    asked: Mutex<Vec<BlockRequest>>,
}

impl Says {
    pub(super) fn new(root: ObjectRoot, manifest: ObjectManifest) -> Arc<Self> {
        Arc::new(Self {
            root,
            manifest,
            asked: Mutex::default(),
        })
    }

    /// The manifest of `len` bytes over a tree that nobody has, with its root, which
    /// `object_manifest_oracle.py` computed from the encoded manifest.
    pub(super) fn of_len(len: u64, root: &str) -> Arc<Self> {
        let len = NonZeroU64::new(len).unwrap();
        let manifest = ObjectManifest::new(BlockSize::MIN, len, TreeRoot::new([7; 32]));
        Self::new(crate::config::object_root(root).unwrap(), manifest)
    }

    pub(super) const fn root(&self) -> ObjectRoot {
        self.root
    }

    /// Every request that it got.
    pub(super) fn asked(&self) -> Vec<BlockRequest> {
        let asked = self.asked.lock().unwrap_or_else(PoisonError::into_inner);
        asked.clone()
    }
}

impl BlockProvider for Says {
    type Object = NoBlocks;

    fn admit(&self, request: &BlockRequest) -> impl Future<Output = Result<NoBlocks, Refusal>> {
        let mut asked = self.asked.lock().unwrap_or_else(PoisonError::into_inner);
        asked.push(*request);
        let is_known = *request.object() == self.root;
        ready(if is_known {
            Ok(NoBlocks(self.manifest))
        } else {
            Err(Refusal::Unavailable)
        })
    }
}

/// An object without a block.
pub(super) struct NoBlocks(ObjectManifest);

impl ServedObject for NoBlocks {
    fn manifest(&self) -> &ObjectManifest {
        &self.0
    }

    fn stored_len(&mut self, _: u64) -> impl Future<Output = Result<u64, Refusal>> + Send {
        ready(Err(Refusal::Unavailable))
    }

    fn proof(&mut self, _: u64) -> impl Future<Output = Result<Vec<u8>, Refusal>> + Send {
        ready(Err(Refusal::Unavailable))
    }

    fn read(
        &mut self,
        _: u64,
        _: u64,
        _: &mut [u8],
    ) -> impl Future<Output = io::Result<usize>> + Send {
        ready(Err(io::ErrorKind::Unsupported.into()))
    }
}

/// A node that gives the blocks before number `.1` and then says nothing more.
pub(super) struct Halting(pub(super) Arc<Holder>, pub(super) u64);

impl BlockProvider for Halting {
    type Object = HaltingObject;

    async fn admit(&self, request: &BlockRequest) -> Result<HaltingObject, Refusal> {
        let lent = Shelf(Arc::clone(&self.0)).admit(request).await?;
        Ok(HaltingObject(lent, self.1))
    }
}

pub(super) struct HaltingObject(Lent, u64);

impl ServedObject for HaltingObject {
    fn manifest(&self) -> &ObjectManifest {
        self.0.manifest()
    }

    async fn stored_len(&mut self, index: u64) -> Result<u64, Refusal> {
        if index >= self.1 {
            pending::<()>().await;
        }
        self.0.stored_len(index).await
    }

    fn proof(&mut self, index: u64) -> impl Future<Output = Result<Vec<u8>, Refusal>> + Send {
        self.0.proof(index)
    }

    fn read(
        &mut self,
        index: u64,
        offset: u64,
        buffer: &mut [u8],
    ) -> impl Future<Output = io::Result<usize>> + Send {
        self.0.read(index, offset, buffer)
    }
}
