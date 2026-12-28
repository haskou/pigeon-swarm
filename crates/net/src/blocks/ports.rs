// SPDX-License-Identifier: AGPL-3.0-only
//! What the block protocol needs from its surroundings: a stream, the check of a
//! block, and the objects that a node serves (ADR 0009 section 2.9).

use std::{future::Future, io};

use libp2p::{
    PeerId,
    futures::{AsyncRead, AsyncWrite, future::Either},
};
use pigeon_proto::{block_protocol::BlockRequest, object_manifest::ObjectManifest};

use super::reader::ReceivedBlock;
use crate::bulk::OpenFailure;

/// A stream that carries the block protocol.
pub trait BlockStream: AsyncRead + AsyncWrite + Unpin + Send {
    /// Reports work that keeps the place of the stream: its stall timeout starts
    /// again.
    fn progress(&self);
}

/// A borrowed stream, for a caller that keeps it.
impl<S: BlockStream> BlockStream for &mut S {
    fn progress(&self) {
        S::progress(self);
    }
}

/// A stream of one kind or of another one.
impl<A: BlockStream, B: BlockStream> BlockStream for Either<A, B> {
    fn progress(&self) {
        match self {
            Self::Left(stream) => stream.progress(),
            Self::Right(stream) => stream.progress(),
        }
    }
}

/// The check of the blocks of one object, whose manifest was checked before.
pub trait BlockVerifier {
    /// The check of one answer, block after block.
    type Range;

    /// The checked manifest. Every index, every length and the end of the object
    /// come from it.
    fn manifest(&self) -> &ObjectManifest;

    /// The check of `count` blocks from block `first`, or `None` when the object
    /// has no such range.
    fn range(&self, first: u64, count: u64) -> Option<Self::Range>;

    /// Whether the next block of `range` is good with the proof that came in front
    /// of it. `false` refuses the block, and with it the rest of the range.
    fn accept(&self, range: &mut Self::Range, proof: &[u8], block: &[u8]) -> bool;
}

/// Why a node does not answer a request, or not go on with an answer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Refusal {
    /// A limit or a budget of the node.
    Busy,
    /// The node does not serve the object: unknown, deleted or not readable. The
    /// other end does not learn which.
    Unavailable,
}

/// The objects that a node serves.
pub trait BlockProvider: Sync {
    /// An object for the time of one answer.
    type Object: ServedObject;

    /// Decides on a request that is well formed. The limits and budgets of the
    /// node come first and the lookup of the object after them, so a peer over
    /// its limit costs no lookup.
    fn admit(
        &self,
        request: &BlockRequest,
    ) -> impl Future<Output = Result<Self::Object, Refusal>> + Send;
}

/// An object for the time of one answer, with the budget of that answer.
pub trait ServedObject: Send {
    /// The manifest of the object.
    fn manifest(&self) -> &ObjectManifest;

    /// The length in bytes of block `index` as it is stored. The budget of the
    /// block is taken here, and an object that is gone is refused here: it is the
    /// first call for each block.
    fn stored_len(&mut self, index: u64) -> impl Future<Output = Result<u64, Refusal>> + Send;

    /// The proof of block `index` as it is stored.
    fn proof(&mut self, index: u64) -> impl Future<Output = Result<Vec<u8>, Refusal>> + Send;

    /// Reads block `index` from byte `offset` into `buffer`, and says how many
    /// bytes it read; 0 only at the end of the stored block.
    fn read(
        &mut self,
        index: u64,
        offset: u64,
        buffer: &mut [u8],
    ) -> impl Future<Output = io::Result<usize>> + Send;
}

/// One way to a node that should hold the object: a connection, or a forwarded
/// path. Sources with one [`PeerId`] are one replica.
pub trait BlockSource: Sync {
    /// The streams it opens.
    type Stream: BlockStream;

    /// The node at the other end.
    fn peer(&self) -> PeerId;

    /// The streams that it carries at once. A source that carries none is never
    /// used, and does not count as one of the connections of its replica.
    fn streams(&self) -> usize;

    /// Opens one stream. It ends by itself, also when the connection ends before
    /// there is an answer.
    fn open(&self) -> impl Future<Output = Result<Self::Stream, OpenFailure>> + Send;
}

/// Where the blocks of a download go.
pub trait BlockSink: Send {
    /// Why a block could not be kept.
    type Error: Send;

    /// Keeps one block. Blocks come one at a time and in no order; each comes
    /// once. The stream of the block reads nothing more until this ends. It has to
    /// end by itself: no limit of the download runs during it.
    fn keep(
        &mut self,
        block: ReceivedBlock,
    ) -> impl Future<Output = Result<(), Self::Error>> + Send;
}
