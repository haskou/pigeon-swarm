// SPDX-License-Identifier: AGPL-3.0-only
//! The asking end of the block protocol: a request, then the reads of
//! [`reader`](super::reader) under the two timeouts of an answer (ADR 0009
//! section 2.9).

use std::{future::Future, time::Duration};

use libp2p::futures::AsyncWriteExt as _;
use pigeon_proto::{
    block_protocol::{BlockRange, BlockRequest},
    object_manifest::ObjectRoot,
};
use tokio::time::{Instant, timeout_at};

use super::{
    error::AskError,
    ports::{BlockStream, BlockVerifier},
    reader::{RangeReader, ReceivedBlock, read_answer_code, read_manifest},
    timeouts::AnswerTimeouts,
};

/// Asks for the manifest of `object` and gives its 1 to 64 bytes. They are not
/// checked: the caller compares them with the object root before it reads them.
/// After a fault, a timeout or an interruption the stream is of no more use: the
/// rest of an answer may still come. A manifest that came is progress of the stream.
///
/// # Errors
/// [`AskError`], never [`AskError::Range`].
pub async fn ask_manifest<S: BlockStream>(
    stream: &mut S,
    object: &ObjectRoot,
    timeouts: &AnswerTimeouts,
) -> Result<Vec<u8>, AskError> {
    let first_byte = Instant::now() + timeouts.first_byte();
    let request = BlockRequest::Manifest(*object);
    until(first_byte, send(stream, &request)).await?;
    until(first_byte, read_answer_code(stream)).await?;
    let manifest = until(Instant::now() + timeouts.block(), read_manifest(stream)).await?;
    stream.progress();
    Ok(manifest)
}

/// Asks for `range` of `object`, whose checked manifest `verifier` holds. The
/// blocks come from [`RangeAnswer::next`]. After a fault, a timeout or an
/// interruption, or when the range was not read to its end, the stream is of no
/// more use: the rest of the answer may still come.
///
/// # Errors
/// [`AskError::Range`] before anything is sent, [`AskError::TimedOut`] or
/// [`AskError::Interrupted`] when the request could not be sent.
pub async fn ask_range<'a, S, V>(
    stream: S,
    object: &ObjectRoot,
    range: BlockRange,
    verifier: &'a V,
    timeouts: &AnswerTimeouts,
) -> Result<RangeAnswer<'a, S, V>, AskError>
where
    S: BlockStream,
    V: BlockVerifier,
{
    let mut reader = RangeReader::new(stream, range, verifier).map_err(AskError::Range)?;
    let first_byte = Instant::now() + timeouts.first_byte();
    let end = range.end();
    let request = BlockRequest::Range(*object, range);
    until(first_byte, send(&mut reader.stream, &request)).await?;
    Ok(RangeAnswer {
        reader,
        first_byte: Some(first_byte),
        block: timeouts.block(),
        end,
    })
}

/// The answer to one range, read block by block.
pub struct RangeAnswer<'a, S, V: BlockVerifier> {
    reader: RangeReader<'a, S, V>,
    /// The end of the wait for the first byte, until that byte was waited for.
    first_byte: Option<Instant>,
    block: Duration,
    /// The number after the last block of the range.
    end: u64,
}

impl<S: BlockStream, V: BlockVerifier> RangeAnswer<'_, S, V> {
    /// The next block of the range, checked, or `None` after the last one. It
    /// reads exactly the bytes of this block and none after it. The time that the
    /// caller takes between two calls is not counted. The last block is progress of
    /// the stream.
    ///
    /// # Errors
    /// [`AskError`]. The answer is over then, and also when this future is
    /// dropped before its end: every later call is an error and reads nothing.
    pub async fn next(&mut self) -> Result<Option<ReceivedBlock>, AskError> {
        if let Some(first_byte) = self.first_byte.take() {
            until(first_byte, self.reader.read_code()).await?;
        }
        let block = until(Instant::now() + self.block, self.reader.next()).await?;
        if block
            .as_ref()
            .is_some_and(|block| block.index() + 1 == self.end)
        {
            self.reader.stream.progress();
        }
        Ok(block)
    }

    /// The stream, for another request. Only after the last block of the range:
    /// before it the rest of this answer may still come.
    pub(super) fn into_stream(self) -> S {
        self.reader.stream
    }
}

/// Runs one step of an exchange, at most until `end`. What is there when the
/// step is polled counts as in time.
async fn until<T>(
    end: Instant,
    step: impl Future<Output = Result<T, AskError>>,
) -> Result<T, AskError> {
    timeout_at(end, step)
        .await
        .unwrap_or(Err(AskError::TimedOut))
}

async fn send<S: BlockStream>(stream: &mut S, request: &BlockRequest) -> Result<(), AskError> {
    let sent = async {
        stream.write_all(&request.encode()).await?;
        stream.flush().await
    };
    sent.await.map_err(AskError::Interrupted)
}
