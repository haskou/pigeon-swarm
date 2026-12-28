// SPDX-License-Identifier: AGPL-3.0-only
//! A stream in memory, for both ends of the block protocol.

use std::{
    io,
    pin::Pin,
    task::{Context, Poll, ready},
};

use libp2p::futures::{
    AsyncRead, AsyncWrite, TryStreamExt as _,
    channel::mpsc::{Receiver, Sender, channel},
    stream::IntoAsyncRead,
};
use pigeon_net::blocks::BlockStream;

/// One end. It takes one write ahead of the reader, and its end is an end for
/// the other one.
pub(super) struct Pipe {
    read: IntoAsyncRead<Receiver<io::Result<Vec<u8>>>>,
    write: Sender<io::Result<Vec<u8>>>,
}

/// Both ends of a stream.
pub(super) fn pipe() -> (Pipe, Pipe) {
    let (to_right, from_left) = channel(0);
    let (to_left, from_right) = channel(0);
    let end = |read: Receiver<_>, write| Pipe {
        read: read.into_async_read(),
        write,
    };
    (end(from_right, to_right), end(from_left, to_left))
}

impl BlockStream for Pipe {
    fn progress(&self) {}
}

impl AsyncRead for Pipe {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut [u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.read).poll_read(cx, buf)
    }
}

impl AsyncWrite for Pipe {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let closed = |_| io::Error::from(io::ErrorKind::BrokenPipe);
        ready!(self.write.poll_ready(cx)).map_err(closed)?;
        self.write.start_send(Ok(buf.to_vec())).map_err(closed)?;
        Poll::Ready(Ok(buf.len()))
    }

    fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_close(mut self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.write.close_channel();
        Poll::Ready(Ok(()))
    }
}
