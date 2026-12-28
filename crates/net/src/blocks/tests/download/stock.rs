// SPDX-License-Identifier: AGPL-3.0-only
//! What a replica of a test serves: a [`Shelf`], with a wrong block or a stop in
//! front of its bytes, and the store that a download fills.

use std::{
    collections::BTreeMap,
    future::Future,
    io,
    sync::{
        Arc, Mutex, MutexGuard, PoisonError,
        atomic::{AtomicBool, Ordering},
    },
};

use pigeon_proto::{block_protocol::BlockRequest, object_manifest::ObjectManifest};
use tokio::sync::{Semaphore, watch};

use super::{Call, Object, Refusal, Shelf, assert_same};
use crate::blocks::{BlockProvider, BlockSink, ReceivedBlock, ServedObject};

/// Holds the bytes of every block from `from` on, after their code and proof are
/// sent, until as many replicas are there as `needs` says.
#[derive(Clone)]
pub(super) struct Stop {
    from: u64,
    needs: usize,
    here: watch::Sender<usize>,
}

impl Stop {
    pub(super) fn new(from: u64, needs: usize) -> Self {
        let (here, _) = watch::channel(0);
        Self { from, needs, here }
    }

    /// A stop that only [`Stop::open`] ends.
    pub(super) fn closed(from: u64) -> Self {
        Self::new(from, usize::MAX)
    }

    pub(super) fn open(&self) {
        self.here.send_replace(usize::MAX);
    }

    /// The replicas that came to the stop.
    pub(super) fn here(&self) -> usize {
        *self.here.borrow()
    }

    async fn pass(&self, index: u64, is_here: &AtomicBool) {
        if index < self.from {
            return;
        }
        if !is_here.swap(true, Ordering::AcqRel) {
            self.here.send_modify(|here| *here = here.saturating_add(1));
        }
        let mut here = self.here.subscribe();
        let passed = here.wait_for(|here| *here >= self.needs).await;
        assert!(passed.is_ok(), "the stop is gone");
    }
}

/// The objects of one replica.
pub(super) struct Stock {
    shelf: Shelf,
    wrong: Option<u64>,
    stop: Option<Stop>,
    is_here: Arc<AtomicBool>,
}

impl Stock {
    pub(super) fn of(shelf: Shelf) -> Self {
        Self {
            shelf,
            wrong: None,
            stop: None,
            is_here: Arc::default(),
        }
    }

    /// The same stock with one changed byte in block `index`.
    pub(super) fn with_wrong_block(self, index: u64) -> Self {
        let wrong = Some(index);
        Self { wrong, ..self }
    }

    pub(super) fn with_stop(self, stop: &Stop) -> Self {
        let stop = Some(stop.clone());
        Self { stop, ..self }
    }

    /// The requests that it got.
    pub(super) fn requests(&self) -> usize {
        let calls = self.shelf.calls().into_iter();
        calls.filter(|call| matches!(call, Call::Admit(_))).count()
    }

    /// The blocks that it started to serve, in their order in time.
    pub(super) fn served(&self) -> Vec<u64> {
        let calls = self.shelf.calls().into_iter();
        let served = calls.filter_map(|call| match call {
            Call::StoredLen(index) => Some(index),
            _ => None,
        });
        served.collect()
    }
}

impl BlockProvider for Stock {
    type Object = Lent;

    async fn admit(&self, request: &BlockRequest) -> Result<Lent, Refusal> {
        Ok(Lent {
            served: self.shelf.admit(request).await?,
            wrong: self.wrong,
            stop: self.stop.clone(),
            is_here: Arc::clone(&self.is_here),
        })
    }
}

/// One object of a [`Stock`] during an answer.
pub(super) struct Lent {
    served: <Shelf as BlockProvider>::Object,
    wrong: Option<u64>,
    stop: Option<Stop>,
    is_here: Arc<AtomicBool>,
}

impl ServedObject for Lent {
    fn manifest(&self) -> &ObjectManifest {
        self.served.manifest()
    }

    fn stored_len(&mut self, index: u64) -> impl Future<Output = Result<u64, Refusal>> + Send {
        self.served.stored_len(index)
    }

    fn proof(&mut self, index: u64) -> impl Future<Output = Result<Vec<u8>, Refusal>> + Send {
        self.served.proof(index)
    }

    async fn read(&mut self, index: u64, offset: u64, buffer: &mut [u8]) -> io::Result<usize> {
        if let Some(stop) = &self.stop {
            stop.pass(index, &self.is_here).await;
        }
        let read = self.served.read(index, offset, buffer).await?;
        if self.wrong == Some(index) && offset == 0 {
            buffer[0] ^= 1;
        }
        Ok(read)
    }
}

/// The disk of a test is full.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct DiskFull;

type Blocks = BTreeMap<u64, (Vec<u8>, bool)>;

/// Keeps the blocks of a download with their last flag. A clone is the same
/// store, so a test can look into it.
#[derive(Clone)]
pub(super) struct Store {
    blocks: Arc<Mutex<Blocks>>,
    /// The blocks it has room for.
    room: usize,
    /// One permit for each block that it may take now.
    turns: Arc<Semaphore>,
}

impl Store {
    pub(super) fn new() -> Self {
        Self::with(usize::MAX, Semaphore::MAX_PERMITS)
    }

    /// A store that is full after `room` blocks.
    pub(super) fn full_after(room: usize) -> Self {
        Self::with(room, Semaphore::MAX_PERMITS)
    }

    /// A store that takes `turns` blocks and then never ends to take one.
    pub(super) fn waiting_after(turns: usize) -> Self {
        Self::with(usize::MAX, turns)
    }

    fn with(room: usize, turns: usize) -> Self {
        Self {
            blocks: Arc::default(),
            room,
            turns: Arc::new(Semaphore::new(turns)),
        }
    }

    fn blocks(&self) -> MutexGuard<'_, Blocks> {
        self.blocks.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// The numbers of the blocks that it has.
    pub(super) fn indices(&self) -> Vec<u64> {
        self.blocks().keys().copied().collect()
    }

    /// Checks that it has these blocks of `object` and no other, each with its
    /// own bytes, and the last flag on the last block of the object alone.
    #[track_caller]
    pub(super) fn assert_has(&self, object: &Object, count: u64, last: u64) {
        assert_eq!(self.indices(), Vec::from_iter(0..count), "blocks kept");
        for (index, (bytes, is_last)) in self.blocks().iter() {
            assert_same(bytes, &object.block(*index));
            assert_eq!(*is_last, *index == last, "the last flag of {index}");
        }
    }
}

impl BlockSink for Store {
    type Error = DiskFull;

    async fn keep(&mut self, block: ReceivedBlock) -> Result<(), DiskFull> {
        let turn = self.turns.acquire().await;
        turn.expect("turns that never end").forget();
        let mut blocks = self.blocks();
        if blocks.len() == self.room {
            return Err(DiskFull);
        }
        let (index, is_last) = (block.index(), block.is_last());
        let before = blocks.insert(index, (block.into_bytes(), is_last));
        assert!(before.is_none(), "block {index} came twice");
        Ok(())
    }
}
