// SPDX-License-Identifier: AGPL-3.0-only
//! Objects of a pattern, their verifier and a provider that records its calls.
//!
//! The verifier compares patterns: a proof has the real length and names its
//! index, a block is made from its index. It stands in for the hash tree of
//! `pigeon-crypto` and says nothing about cryptography.

use std::{
    collections::VecDeque,
    future::{Future, ready},
    io, iter,
    num::NonZeroU64,
    ops::Range,
    sync::{Arc, Mutex, PoisonError},
};

use pigeon_proto::{
    block_protocol::BlockRequest,
    object_manifest::{BlockSize, OBJECT_HASH_BYTES, ObjectManifest, ObjectRoot, TreeRoot},
};

use super::super::{BlockProvider, BlockVerifier, Refusal, ServedObject};

/// The period of a block pattern. No copy buffer has a length that it divides,
/// so a piece of a block at a wrong offset is a different piece.
const PERIOD: usize = 251;

/// An object whose blocks follow from their indices.
#[derive(Debug, Clone)]
pub(super) struct Object {
    root: ObjectRoot,
    manifest: ObjectManifest,
}

impl Object {
    /// The object with the root `name`, `name`, .. and `len` bytes.
    pub(super) fn new(name: u8, block_size_log2: u8, len: u64) -> Self {
        Self {
            root: ObjectRoot::new([name; OBJECT_HASH_BYTES]),
            manifest: ObjectManifest::new(
                BlockSize::from_log2(block_size_log2).expect("a block size"),
                NonZeroU64::new(len).expect("a length"),
                TreeRoot::new([name; OBJECT_HASH_BYTES]),
            ),
        }
    }

    pub(super) const fn root(&self) -> &ObjectRoot {
        &self.root
    }

    pub(super) fn proof(&self, index: u64) -> Vec<u8> {
        let named = index.to_be_bytes().into_iter();
        named
            .chain(iter::repeat(0x70))
            .take(self.manifest.proof_len(index))
            .collect()
    }

    pub(super) fn block(&self, index: u64) -> Vec<u8> {
        let len = usize::try_from(self.manifest.block_len(index)).expect("a block in memory");
        pattern(index, len)
    }

    pub(super) fn leaf_hash(index: u64) -> [u8; OBJECT_HASH_BYTES] {
        [0xa0 ^ low_byte(index); OBJECT_HASH_BYTES]
    }

    /// The whole answer to a range: for each block `0x00`, the proof, the block.
    pub(super) fn answer(&self, first: u64, count: u64) -> Vec<u8> {
        (first..first + count)
            .flat_map(|index| [vec![0x00], self.proof(index), self.block(index)].concat())
            .collect()
    }

    /// The whole answer to a request for the manifest.
    pub(super) fn manifest_answer(&self) -> Vec<u8> {
        [&[0x00, 42][..], &self.manifest.encode()].concat()
    }

    /// The request for the manifest, by its layout.
    pub(super) fn manifest_request(&self) -> Vec<u8> {
        [&[0x01][..], self.root.as_bytes()].concat()
    }

    /// The request for a range, by its layout.
    pub(super) fn range_request(&self, first: u64, count: u8) -> Vec<u8> {
        [
            &[0x02][..],
            self.root.as_bytes(),
            &first.to_be_bytes(),
            &[count],
        ]
        .concat()
    }
}

fn low_byte(index: u64) -> u8 {
    index.to_le_bytes()[0]
}

/// The first `len` bytes of a block with this index.
fn pattern(index: u64, len: usize) -> Vec<u8> {
    let start = low_byte(index);
    let period: Vec<u8> = (0..=250_u8).map(|byte| byte.wrapping_add(start)).collect();
    debug_assert_eq!(period.len(), PERIOD);
    period.into_iter().cycle().take(len).collect()
}

impl BlockVerifier for Object {
    type Range = Range<u64>;

    fn manifest(&self) -> &ObjectManifest {
        &self.manifest
    }

    fn range(&self, first: u64, count: u64) -> Option<Range<u64>> {
        let end = first.checked_add(count)?;
        (count > 0 && end <= self.manifest.block_count()).then_some(first..end)
    }

    fn accept(
        &self,
        range: &mut Range<u64>,
        proof: &[u8],
        block: &[u8],
    ) -> Option<[u8; OBJECT_HASH_BYTES]> {
        let index = range.next()?;
        if proof == self.proof(index) && block == self.block(index) {
            Some(Self::leaf_hash(index))
        } else {
            *range = 0..0;
            None
        }
    }
}

/// One call that the provider or an object of it got.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Call {
    Admit(BlockRequest),
    StoredLen(u64),
    Proof(u64),
    Read { index: u64, offset: u64, len: usize },
}

impl Call {
    /// The block that the call is about.
    pub(super) const fn block(&self) -> Option<u64> {
        match self {
            Self::Admit(_) => None,
            Self::StoredLen(index) | Self::Proof(index) | Self::Read { index, .. } => Some(*index),
        }
    }
}

/// What is wrong with one stored block.
#[derive(Debug, Clone, Copy)]
pub(super) enum Flaw {
    /// Its budget or its object is gone.
    Refused(Refusal),
    /// It is stored with this length.
    Len(u64),
    /// Its proof is stored with this length.
    ProofLen(usize),
    /// It cannot be read from this offset on.
    Unreadable(u64),
    /// It ends at this offset, though its stored length says more.
    EndsAt(u64),
}

type Calls = Arc<Mutex<Vec<Call>>>;

/// A provider of a few objects.
#[derive(Default)]
pub(super) struct Shelf {
    objects: Vec<Object>,
    flaw: Option<(u64, Flaw)>,
    refusals: Mutex<VecDeque<Refusal>>,
    calls: Calls,
}

impl Shelf {
    pub(super) fn of(objects: &[&Object]) -> Self {
        Self {
            objects: objects.iter().map(|object| (*object).clone()).collect(),
            ..Self::default()
        }
    }

    /// The same shelf with a flaw in the blocks of one index.
    pub(super) fn with_flaw(self, index: u64, flaw: Flaw) -> Self {
        Self {
            flaw: Some((index, flaw)),
            ..self
        }
    }

    /// The same shelf, which refuses the first requests with these reasons.
    pub(super) fn refusing(self, refusals: &[Refusal]) -> Self {
        Self {
            refusals: Mutex::new(refusals.iter().copied().collect()),
            ..self
        }
    }

    pub(super) fn calls(&self) -> Vec<Call> {
        let calls = self.calls.lock().unwrap_or_else(PoisonError::into_inner);
        calls.clone()
    }
}

fn record(calls: &Calls, call: Call) {
    let mut calls = calls.lock().unwrap_or_else(PoisonError::into_inner);
    calls.push(call);
}

impl Shelf {
    fn lend(&self, request: &BlockRequest) -> Result<Served, Refusal> {
        record(&self.calls, Call::Admit(*request));
        let refusal = {
            let mut refusals = self.refusals.lock().unwrap_or_else(PoisonError::into_inner);
            refusals.pop_front()
        };
        if let Some(refusal) = refusal {
            return Err(refusal);
        }
        let object = self
            .objects
            .iter()
            .find(|object| object.root == *request.object());
        Ok(Served {
            object: object.ok_or(Refusal::Unavailable)?.clone(),
            flaw: self.flaw,
            calls: Arc::clone(&self.calls),
        })
    }
}

impl BlockProvider for Shelf {
    type Object = Served;

    fn admit(
        &self,
        request: &BlockRequest,
    ) -> impl Future<Output = Result<Served, Refusal>> + Send {
        ready(self.lend(request))
    }
}

/// One object of a [`Shelf`] during an answer.
pub(super) struct Served {
    object: Object,
    flaw: Option<(u64, Flaw)>,
    calls: Calls,
}

impl Served {
    fn flaw_of(&self, index: u64) -> Option<Flaw> {
        self.flaw
            .filter(|(flawed, _)| *flawed == index)
            .map(|(_, flaw)| flaw)
    }

    /// Copies the stored bytes of block `index` from `offset` on.
    fn copy(&self, index: u64, offset: u64, buffer: &mut [u8]) -> io::Result<usize> {
        let end = match self.flaw_of(index) {
            Some(Flaw::Unreadable(from)) if offset >= from => {
                return Err(io::Error::other("the disk failed"));
            }
            Some(Flaw::Unreadable(end) | Flaw::EndsAt(end) | Flaw::Len(end)) => end,
            _ => self.object.manifest.block_len(index),
        };
        let stored = pattern(index, usize::try_from(end).expect("a block in memory"));
        let from = usize::try_from(offset).expect("an offset in memory");
        let left = stored.get(from..).unwrap_or_default();
        let count = left.len().min(buffer.len());
        buffer[..count].copy_from_slice(&left[..count]);
        Ok(count)
    }
}

impl ServedObject for Served {
    fn manifest(&self) -> &ObjectManifest {
        &self.object.manifest
    }

    fn stored_len(&mut self, index: u64) -> impl Future<Output = Result<u64, Refusal>> + Send {
        record(&self.calls, Call::StoredLen(index));
        ready(match self.flaw_of(index) {
            Some(Flaw::Refused(refusal)) => Err(refusal),
            Some(Flaw::Len(len)) => Ok(len),
            _ => Ok(self.object.manifest.block_len(index)),
        })
    }

    fn proof(&mut self, index: u64) -> impl Future<Output = Result<Vec<u8>, Refusal>> + Send {
        record(&self.calls, Call::Proof(index));
        let mut proof = self.object.proof(index);
        if let Some(Flaw::ProofLen(len)) = self.flaw_of(index) {
            proof.resize(len, 0x70);
        }
        ready(Ok(proof))
    }

    fn read(
        &mut self,
        index: u64,
        offset: u64,
        buffer: &mut [u8],
    ) -> impl Future<Output = io::Result<usize>> + Send {
        let len = buffer.len();
        record(&self.calls, Call::Read { index, offset, len });
        ready(self.copy(index, offset, buffer))
    }
}
