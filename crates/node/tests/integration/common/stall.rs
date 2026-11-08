// SPDX-License-Identifier: AGPL-3.0-only
//! A client codec whose request never ends, for the tests of what a node does
//! with a stream that is opened and never finished.
#![allow(dead_code, reason = "each test binary uses a subset")]

use std::{io, time::Duration};

use libp2p::{
    StreamProtocol,
    futures::{AsyncRead, AsyncWrite, AsyncWriteExt as _},
    request_response,
};

/// A request that never ends: one byte every 100 ms.
#[derive(Debug, Default, Clone, Copy)]
pub struct StallCodec;

impl request_response::Codec for StallCodec {
    type Protocol = StreamProtocol;
    type Request = ();
    type Response = ();

    fn read_request<T>(
        &mut self,
        _: &StreamProtocol,
        _: &mut T,
    ) -> impl Future<Output = io::Result<()>> + Send
    where
        T: AsyncRead + Unpin + Send,
    {
        // Never called: this client only writes a request.
        std::future::ready(Err(io::ErrorKind::Unsupported.into()))
    }

    fn read_response<T>(
        &mut self,
        _: &StreamProtocol,
        _: &mut T,
    ) -> impl Future<Output = io::Result<()>> + Send
    where
        T: AsyncRead + Unpin + Send,
    {
        // Never called: this client only writes a request.
        std::future::ready(Err(io::ErrorKind::Unsupported.into()))
    }

    async fn write_request<T>(&mut self, _: &StreamProtocol, io: &mut T, (): ()) -> io::Result<()>
    where
        T: AsyncWrite + Unpin + Send,
    {
        // The node reads a request up to the end of the stream, so it holds
        // this stream for as long as it stays open. One byte every 100 ms is
        // far below the request caps, and a write fails the moment the node
        // has dropped the stream.
        loop {
            io.write_all(&[0]).await?;
            io.flush().await?;
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
    }

    fn write_response<T>(
        &mut self,
        _: &StreamProtocol,
        _: &mut T,
        (): (),
    ) -> impl Future<Output = io::Result<()>> + Send
    where
        T: AsyncWrite + Unpin + Send,
    {
        // Never called: this client only writes a request.
        std::future::ready(Err(io::ErrorKind::Unsupported.into()))
    }
}
