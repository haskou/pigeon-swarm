// SPDX-License-Identifier: AGPL-3.0-only
//! Client side of the `libp2p` request-response codec for `/pigeon/mailbox/0`.
//!
//! One request and one response per stream, the same framing as the node's
//! codec (`pigeon_node::codec`): the node crate is off limits to the `sdk`
//! (spec section 2.2), so the few lines are repeated here until the transport
//! moves into `pigeon-net`. Reads are capped at the protocol limit plus one
//! byte before anything is buffered or parsed.

use std::io;

use libp2p::{
    StreamProtocol,
    futures::{AsyncRead, AsyncReadExt as _, AsyncWrite, AsyncWriteExt as _},
    request_response,
};
use pigeon_proto::mailbox::{
    MAX_REQUEST_BYTES, MAX_RESPONSE_BYTES, PROTOCOL_NAME, ProtoError, Request, Response,
};

/// The protocol identifier, as a `libp2p` type.
#[must_use]
pub const fn protocol() -> StreamProtocol {
    StreamProtocol::new(PROTOCOL_NAME)
}

/// Codec for [`Request`] and [`Response`].
#[derive(Debug, Default, Clone, Copy)]
pub struct MailboxCodec;

async fn read_limited<T>(io: &mut T, max: usize) -> io::Result<Vec<u8>>
where
    T: AsyncRead + Unpin + Send,
{
    let mut buf = Vec::new();
    // One byte over the limit is enough for the decoder to reject the message.
    io.take(max as u64 + 1).read_to_end(&mut buf).await?;
    Ok(buf)
}

fn invalid(err: ProtoError) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, err)
}

impl request_response::Codec for MailboxCodec {
    type Protocol = StreamProtocol;
    type Request = Request;
    type Response = Response;

    async fn read_request<T>(&mut self, _: &StreamProtocol, io: &mut T) -> io::Result<Request>
    where
        T: AsyncRead + Unpin + Send,
    {
        let bytes = read_limited(io, MAX_REQUEST_BYTES).await?;
        Request::decode(&bytes).map_err(invalid)
    }

    async fn read_response<T>(&mut self, _: &StreamProtocol, io: &mut T) -> io::Result<Response>
    where
        T: AsyncRead + Unpin + Send,
    {
        let bytes = read_limited(io, MAX_RESPONSE_BYTES).await?;
        Response::decode(&bytes).map_err(invalid)
    }

    async fn write_request<T>(
        &mut self,
        _: &StreamProtocol,
        io: &mut T,
        request: Request,
    ) -> io::Result<()>
    where
        T: AsyncWrite + Unpin + Send,
    {
        io.write_all(&request.encode().map_err(invalid)?).await
    }

    async fn write_response<T>(
        &mut self,
        _: &StreamProtocol,
        io: &mut T,
        response: Response,
    ) -> io::Result<()>
    where
        T: AsyncWrite + Unpin + Send,
    {
        io.write_all(&response.encode().map_err(invalid)?).await
    }
}

#[cfg(test)]
mod tests {
    use libp2p::futures::io::Cursor;
    use pigeon_proto::mailbox::{MailboxId, Put};
    use request_response::Codec as _;

    use super::*;

    #[tokio::test]
    async fn a_request_survives_the_codec() {
        let request = Request::Put(Put {
            mailbox_id: MailboxId::new([3; 32]),
            blob: vec![1, 2, 3],
            replica: false,
        });
        let mut wire = Cursor::new(Vec::new());
        MailboxCodec
            .write_request(&protocol(), &mut wire, request.clone())
            .await
            .unwrap();
        let mut wire = Cursor::new(wire.into_inner());
        let read = MailboxCodec
            .read_request(&protocol(), &mut wire)
            .await
            .unwrap();
        assert_eq!(read, request);
    }

    #[tokio::test]
    async fn an_oversized_response_stream_is_rejected_without_reading_it_all() {
        let mut wire = Cursor::new(vec![0xFF; MAX_RESPONSE_BYTES * 2]);
        let err = MailboxCodec
            .read_response(&protocol(), &mut wire)
            .await
            .unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);
        assert_eq!(wire.position(), MAX_RESPONSE_BYTES as u64 + 1);
    }
}
