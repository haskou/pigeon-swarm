// SPDX-License-Identifier: AGPL-3.0-only
//! Readers and a writer that end, stall or fail on purpose, for the tests of the
//! byte budgets of both protocols (`mailbox_v1::budget_tests`,
//! `directory::tests::read_budget`). Nothing waits for time: a stream that
//! stalls is a reader that never becomes ready, and a timeout is the drop of the
//! future the library drops.

use std::{
    io,
    pin::Pin,
    task::{Context, Poll},
};

use libp2p::futures::{AsyncRead, AsyncWrite, io::Cursor};

/// A reader that gives the bytes it was made with, then fails like a reset
/// stream.
pub(crate) struct ThenReset(pub(crate) Cursor<Vec<u8>>);

impl AsyncRead for ThenReset {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut [u8],
    ) -> Poll<io::Result<usize>> {
        match Pin::new(&mut self.0).poll_read(cx, buf) {
            Poll::Ready(Ok(0)) => Poll::Ready(Err(io::ErrorKind::ConnectionReset.into())),
            other => other,
        }
    }
}

/// A reader that gives the bytes it was made with, then never becomes ready:
/// a peer that stops sending.
pub(crate) struct ThenStall(pub(crate) Cursor<Vec<u8>>);

impl AsyncRead for ThenStall {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut [u8],
    ) -> Poll<io::Result<usize>> {
        match Pin::new(&mut self.0).poll_read(cx, buf) {
            Poll::Ready(Ok(0)) => Poll::Pending,
            other => other,
        }
    }
}

/// A writer that never becomes ready: a peer that does not read its answer.
pub(crate) struct StalledWriter;

impl AsyncWrite for StalledWriter {
    fn poll_write(self: Pin<&mut Self>, _: &mut Context<'_>, _: &[u8]) -> Poll<io::Result<usize>> {
        Poll::Pending
    }

    fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Pending
    }

    fn poll_close(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Pending
    }
}
