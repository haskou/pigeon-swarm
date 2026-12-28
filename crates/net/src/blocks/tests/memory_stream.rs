// SPDX-License-Identifier: AGPL-3.0-only
//! A stream in memory that counts. The test plays its other end: it gives bytes,
//! gives room for the answer, and sees what was asked of the stream.

use std::{
    io,
    pin::Pin,
    sync::{Arc, Mutex, MutexGuard, PoisonError},
    task::{Context, Poll, Waker},
};

use libp2p::futures::{AsyncRead, AsyncWrite};

use super::super::BlockStream;

/// The most bytes that one read or one write moves, so no code can count on a
/// whole message in one step.
const PIECE: usize = 4096;

/// Twice the longest answer (4 MiB of blocks). A sender that never stops fails
/// here instead of filling the memory.
const MOST_WRITTEN: usize = 8 * 1024 * 1024;

/// What a read finds after the last byte.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Then {
    /// The end of the stream.
    End,
    /// Nothing yet.
    Wait,
    /// The error of a stream that was reset.
    Reset,
}

/// One read that was asked of the stream.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct Asked {
    /// The bytes that were read before.
    pub(super) at: usize,
    /// The length of the buffer.
    pub(super) len: usize,
}

struct State {
    input: Vec<u8>,
    read: usize,
    then: Then,
    asked: Vec<Asked>,
    written: Vec<u8>,
    flushed: usize,
    room: usize,
    progress: Vec<usize>,
    dropped: bool,
    waiting: Vec<Waker>,
}

fn lock(state: &Mutex<State>) -> MutexGuard<'_, State> {
    state.lock().unwrap_or_else(PoisonError::into_inner)
}

/// The end under test.
pub(super) struct MemoryStream(Arc<Mutex<State>>);

/// The end of the test.
pub(super) struct OtherEnd(Arc<Mutex<State>>);

/// A stream that gives `input` and then `then`, with room for any answer.
pub(super) fn stream(input: Vec<u8>, then: Then) -> (MemoryStream, OtherEnd) {
    let state = Arc::new(Mutex::new(State {
        input,
        read: 0,
        then,
        asked: Vec::new(),
        written: Vec::new(),
        flushed: 0,
        room: usize::MAX,
        progress: Vec::new(),
        dropped: false,
        waiting: Vec::new(),
    }));
    (MemoryStream(Arc::clone(&state)), OtherEnd(state))
}

impl OtherEnd {
    /// Sends more bytes.
    pub(super) fn send(&self, bytes: &[u8]) {
        let mut state = lock(&self.0);
        state.input.extend_from_slice(bytes);
        state.waiting.drain(..).for_each(Waker::wake);
    }

    /// Takes `room` bytes in all from the end under test.
    pub(super) fn set_room(&self, room: usize) {
        let mut state = lock(&self.0);
        state.room = room;
        state.waiting.drain(..).for_each(Waker::wake);
    }

    /// The bytes that the end under test read.
    pub(super) fn read(&self) -> usize {
        lock(&self.0).read
    }

    /// Every read that was asked, also those that found nothing.
    pub(super) fn asked(&self) -> Vec<Asked> {
        lock(&self.0).asked.clone()
    }

    /// The bytes that were written, flushed or not.
    pub(super) fn written(&self) -> Vec<u8> {
        lock(&self.0).written.clone()
    }

    /// The bytes that arrived: those that were flushed.
    pub(super) fn arrived(&self) -> Vec<u8> {
        let state = lock(&self.0);
        state.written[..state.flushed].to_vec()
    }

    /// For each report of progress, the bytes that had arrived before it.
    pub(super) fn progress(&self) -> Vec<usize> {
        lock(&self.0).progress.clone()
    }

    pub(super) fn is_dropped(&self) -> bool {
        lock(&self.0).dropped
    }
}

impl Drop for MemoryStream {
    fn drop(&mut self) {
        lock(&self.0).dropped = true;
    }
}

impl BlockStream for MemoryStream {
    fn progress(&self) {
        let mut state = lock(&self.0);
        let arrived = state.flushed;
        state.progress.push(arrived);
    }
}

impl AsyncRead for MemoryStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut [u8],
    ) -> Poll<io::Result<usize>> {
        let mut state = lock(&self.0);
        let (at, len) = (state.read, buf.len());
        state.asked.push(Asked { at, len });
        let count = len.min(PIECE).min(state.input.len() - at);
        if count == 0 && len > 0 {
            return match state.then {
                Then::End => Poll::Ready(Ok(0)),
                Then::Reset => Poll::Ready(Err(io::ErrorKind::ConnectionReset.into())),
                Then::Wait => {
                    state.waiting.push(cx.waker().clone());
                    Poll::Pending
                }
            };
        }
        buf[..count].copy_from_slice(&state.input[at..at + count]);
        state.read += count;
        Poll::Ready(Ok(count))
    }
}

impl AsyncWrite for MemoryStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let mut state = lock(&self.0);
        let count = buf.len().min(PIECE).min(state.room - state.written.len());
        if count == 0 && !buf.is_empty() {
            state.waiting.push(cx.waker().clone());
            return Poll::Pending;
        }
        state.written.extend_from_slice(&buf[..count]);
        assert!(
            state.written.len() <= MOST_WRITTEN,
            "an answer without an end"
        );
        Poll::Ready(Ok(count))
    }

    fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        let mut state = lock(&self.0);
        state.flushed = state.written.len();
        Poll::Ready(Ok(()))
    }

    fn poll_close(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.poll_flush(cx)
    }
}
