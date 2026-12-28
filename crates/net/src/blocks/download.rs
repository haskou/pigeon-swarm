// SPDX-License-Identifier: AGPL-3.0-only
//! A download from several replicas at once (ADR 0009 section 2.9). It does what
//! the [`schedule`](super::schedule) orders, in one future and without a task of
//! its own, so whoever drops it drops every stream with it.

use std::{
    collections::{BTreeMap, VecDeque},
    error::Error,
    fmt,
    future::Future,
    io,
    ops::Range,
    pin::Pin,
    task::{Context, Poll},
};

use libp2p::futures::{StreamExt as _, future::BoxFuture, stream::FuturesUnordered};
use pigeon_proto::{
    block_protocol::{BlockRange, ObjectUnavailable},
    object_manifest::ObjectRoot,
};
use tokio::time::{Instant, sleep_until};

use super::{
    ask::{RangeAnswer, ask_range},
    error::AskError,
    limits::DownloadLimits,
    ports::{BlockSink, BlockSource, BlockStream, BlockVerifier},
    reader::ReceivedBlock,
    schedule::{End, Event, Order, Schedule, Source, StreamId, WantedError},
    timeouts::AnswerTimeouts,
};
use crate::bulk::OpenFailure;

/// Why a download ended without every wanted block. The blocks that the sink has
/// stay good, and a later download asks only for the others.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DownloadError<E> {
    /// The wanted blocks are not blocks to ask for. Nothing was opened.
    Wanted(WantedError),
    /// No replica can give the rest.
    Unavailable(ObjectUnavailable),
    /// The sink could not keep a block.
    Sink(E),
}

impl<E> fmt::Display for DownloadError<E> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Wanted(_) => "the wanted blocks cannot be asked for",
            Self::Unavailable(_) => "no node can give the rest of the object",
            Self::Sink(_) => "a block could not be kept",
        })
    }
}

impl<E: Error + 'static> Error for DownloadError<E> {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Wanted(error) => Some(error),
            Self::Unavailable(error) => Some(error),
            Self::Sink(error) => Some(error),
        }
    }
}

/// Downloads the `wanted` blocks of `object` from `sources` into `sink`:
/// intervals of block numbers, ascending and apart, `0..block_count` for the
/// whole object. `verifier` holds the checked manifest of `object`.
///
/// It holds at most one block with its proof for each stream, and that one goes
/// to the sink before the stream reads the next. It has no time limit in all:
/// whoever wants one drops it.
///
/// # Errors
/// [`DownloadError`].
pub async fn download<V, R, K>(
    object: &ObjectRoot,
    verifier: &V,
    wanted: &[Range<u64>],
    sources: &[R],
    sink: &mut K,
    limits: &DownloadLimits,
) -> Result<(), DownloadError<K::Error>>
where
    V: BlockVerifier<Range: Send> + Sync,
    R: BlockSource,
    K: BlockSink,
{
    let known: Vec<_> = sources
        .iter()
        .map(|source| Source {
            peer: source.peer(),
            streams: source.streams(),
        })
        .collect();
    let schedule = Schedule::new(limits, verifier.manifest(), wanted, &known);
    let mut schedule = schedule.map_err(DownloadError::Wanted)?;
    let mut streams = Streams {
        asking: Asking {
            object: *object,
            verifier,
            timeouts: limits.settings().timeouts,
        },
        sources,
        resting: BTreeMap::new(),
        steps: FuturesUnordered::new(),
        sink: Some(sink),
        blocks: VecDeque::new(),
    };
    let start = Instant::now();
    let mut event = Event::Time;
    let end = loop {
        let kept = match event {
            Event::Kept(stream) => Some(stream),
            _ => None,
        };
        let orders = schedule.on(event, start.elapsed());
        if let Some(end) = streams.follow(orders) {
            break end;
        }
        if let Some(stream) = kept {
            streams.read_on(stream);
        }
        let alarm = schedule.next_time().map(|time| start + time);
        event = streams.next(alarm).await.map_err(DownloadError::Sink)?;
    };
    match end {
        End::Whole => Ok(()),
        End::Unavailable { holders_asked } => Err(DownloadError::Unavailable(ObjectUnavailable {
            object: *object,
            holders_asked,
        })),
    }
}

/// What every range of the download is asked with.
struct Asking<'a, V> {
    object: ObjectRoot,
    verifier: &'a V,
    timeouts: AnswerTimeouts,
}

impl<V> Clone for Asking<'_, V> {
    fn clone(&self) -> Self {
        *self
    }
}

impl<V> Copy for Asking<'_, V> {}

/// The answer to a range with the block that came last.
type Answered<'a, S, V> = (RangeAnswer<'a, S, V>, ReceivedBlock);

impl<'a, V: BlockVerifier> Asking<'a, V> {
    /// Asks for `range` and waits for its first block.
    async fn ask<S: BlockStream>(
        self,
        stream: S,
        range: BlockRange,
    ) -> Result<Answered<'a, S, V>, AskError> {
        let answer = ask_range(stream, &self.object, range, self.verifier, &self.timeouts);
        next_block(answer.await?).await
    }
}

/// Waits for the next block of an answer that is not whole.
async fn next_block<S: BlockStream, V: BlockVerifier>(
    mut answer: RangeAnswer<'_, S, V>,
) -> Result<Answered<'_, S, V>, AskError> {
    let block = answer.next().await?;
    let block = block.ok_or_else(|| AskError::Interrupted(io::ErrorKind::UnexpectedEof.into()))?;
    Ok((answer, block))
}

/// A stream that does nothing at the moment.
enum Resting<'a, S, V: BlockVerifier> {
    /// It waits for a range.
    Open(S),
    /// Its block is at the sink, or waits for it.
    Answering(RangeAnswer<'a, S, V>),
}

/// What came of a step.
enum Outcome<'a, S, V: BlockVerifier, K: BlockSink> {
    Opened(Result<S, OpenFailure>),
    Answered(Result<Answered<'a, S, V>, AskError>),
    /// The sink comes back with it.
    Kept(&'a mut K, Result<(), K::Error>),
}

/// One thing that a stream waits for.
struct Step<'a, S, V: BlockVerifier, K: BlockSink> {
    stream: StreamId,
    work: BoxFuture<'a, Outcome<'a, S, V, K>>,
}

impl<'a, S, V: BlockVerifier, K: BlockSink> Future for Step<'a, S, V, K> {
    type Output = (StreamId, Outcome<'a, S, V, K>);

    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        let stream = self.stream;
        let outcome = self.work.as_mut().poll(cx);
        outcome.map(|outcome| (stream, outcome))
    }
}

/// The streams of a download and the sink. A stream is in `resting` or in a
/// step of its own. While its block is at the sink it rests, and the step with
/// its number is the one of the sink.
struct Streams<'a, V: BlockVerifier, R: BlockSource, K: BlockSink> {
    asking: Asking<'a, V>,
    sources: &'a [R],
    resting: BTreeMap<StreamId, Resting<'a, R::Stream, V>>,
    steps: FuturesUnordered<Step<'a, R::Stream, V, K>>,
    /// `None` while it takes a block.
    sink: Option<&'a mut K>,
    /// The blocks that wait for the sink, at most one of a stream.
    blocks: VecDeque<(StreamId, ReceivedBlock)>,
}

impl<'a, V, R, K> Streams<'a, V, R, K>
where
    V: BlockVerifier<Range: Send> + Sync,
    R: BlockSource,
    K: BlockSink,
{
    fn start(
        &self,
        stream: StreamId,
        work: impl Future<Output = Outcome<'a, R::Stream, V, K>> + Send + 'a,
    ) {
        let work = Box::pin(work);
        self.steps.push(Step { stream, work });
    }

    /// Does what the schedule says. Gives the end of the download.
    fn follow(&mut self, orders: Vec<Order>) -> Option<End> {
        for order in orders {
            match order {
                Order::Open { stream, source } => {
                    let source = &self.sources[source];
                    self.start(stream, async { Outcome::Opened(source.open().await) });
                }
                Order::Ask { stream, range } => self.ask(stream, range),
                Order::Close(stream) => self.close(stream),
                Order::End(end) => return Some(end),
            }
        }
        None
    }

    fn ask(&mut self, id: StreamId, range: BlockRange) {
        let stream = match self.resting.remove(&id) {
            Some(Resting::Open(stream)) => stream,
            Some(Resting::Answering(answer)) => answer.into_stream(),
            None => return,
        };
        let asking = self.asking;
        self.start(id, async move {
            Outcome::Answered(asking.ask(stream, range).await)
        });
    }

    /// Drops the stream now, before any other stream is polled, so a block that it
    /// has ready goes nowhere.
    fn close(&mut self, id: StreamId) {
        if self.resting.remove(&id).is_none() {
            let steps = std::mem::take(&mut self.steps);
            self.steps = steps.into_iter().filter(|step| step.stream != id).collect();
        }
    }

    /// Reads the next block of an answer whose last block is kept, unless the
    /// stream got a new range or was closed.
    fn read_on(&mut self, id: StreamId) {
        if let Some(Resting::Answering(answer)) = self.resting.remove(&id) {
            self.start(id, async { Outcome::Answered(next_block(answer).await) });
        }
    }

    /// Gives the sink the next block, unless it is at work.
    fn keep_next(&mut self) {
        let Some(sink) = self.sink.take() else {
            return;
        };
        let Some((stream, block)) = self.blocks.pop_front() else {
            self.sink = Some(sink);
            return;
        };
        self.start(stream, async {
            let kept = sink.keep(block).await;
            Outcome::Kept(sink, kept)
        });
    }

    /// Waits for what happens next, at most until `alarm`. What happens at that
    /// moment comes before it.
    async fn next(&mut self, alarm: Option<Instant>) -> Result<Event, K::Error> {
        let time = async {
            match alarm {
                Some(alarm) => sleep_until(alarm).await,
                None => std::future::pending().await,
            }
        };
        let (stream, outcome) = tokio::select! {
            biased;
            Some(done) = self.steps.next() => done,
            () = time => return Ok(Event::Time),
        };
        Ok(match outcome {
            Outcome::Opened(Ok(open)) => {
                self.resting.insert(stream, Resting::Open(open));
                Event::Opened(stream)
            }
            Outcome::Opened(Err(failure)) => Event::OpenFailed(stream, failure),
            Outcome::Answered(Ok((answer, block))) => {
                self.resting.insert(stream, Resting::Answering(answer));
                self.blocks.push_back((stream, block));
                self.keep_next();
                Event::Verified(stream)
            }
            Outcome::Answered(Err(error)) => Event::AskFailed(stream, error),
            Outcome::Kept(sink, kept) => {
                kept?;
                self.sink = Some(sink);
                self.keep_next();
                Event::Kept(stream)
            }
        })
    }
}
