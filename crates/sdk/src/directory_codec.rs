// SPDX-License-Identifier: AGPL-3.0-only
//! Client side of the `libp2p` request-response codec for
//! `/pigeon/directory/0` (ADR 0014 section 2.1).
//!
//! One request and one response per stream, the same framing as the node's
//! codec (`pigeon_node::directory::codec`): `pigeon-node` is off limits to the
//! `sdk` (spec section 2.2), so the few lines are repeated here, on top of the
//! wire types of `pigeon-net`. A response stream is read **up to the cap of
//! the message it carries**, chosen from its first byte, plus one byte, before
//! anything is buffered or parsed.
//!
//! The client never serves the protocol: reading a request and writing a
//! response are refused as unsupported.

use std::{future::Future, io};

use libp2p::{
    StreamProtocol,
    futures::{AsyncRead, AsyncReadExt as _, AsyncWrite, AsyncWriteExt as _},
    request_response,
};
use pigeon_net::directory::{
    DirectoryRequest, DirectoryResponse, DirectoryWireError, PROTOCOL_NAME, response_cap,
};

/// The protocol identifier, as a `libp2p` type.
#[must_use]
pub const fn protocol() -> StreamProtocol {
    StreamProtocol::new(PROTOCOL_NAME)
}

/// Codec for [`DirectoryRequest`] and [`DirectoryResponse`], outbound only.
#[derive(Debug, Default, Clone, Copy)]
pub struct DirectoryCodec;

fn invalid(error: DirectoryWireError) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, error)
}

fn unsupported() -> io::Error {
    io::Error::new(
        io::ErrorKind::Unsupported,
        "the client does not serve /pigeon/directory/0",
    )
}

/// Reads one response: its first byte, then at most the cap of that kind of
/// message plus one more byte (enough for the decoder to refuse it).
async fn read_capped<T>(io: &mut T) -> io::Result<Vec<u8>>
where
    T: AsyncRead + Unpin + Send,
{
    let mut first = [0_u8; 1];
    if io.read(&mut first).await? == 0 {
        return Ok(Vec::new());
    }
    let Ok(cap) = response_cap(first[0]) else {
        // No response starts with this byte: the decoder says so from one byte.
        return Ok(first.to_vec());
    };
    // Fail closed: a cap that does not fit the reader's width is an error of
    // the stream, never "no limit".
    let rest = u64::try_from(cap)
        .map_err(|_| invalid(DirectoryWireError::TooLarge { len: cap, max: cap }))?;
    let mut buffer = first.to_vec();
    // `cap + 1` bytes in all: `cap` is the largest message, one more refuses it.
    io.take(rest).read_to_end(&mut buffer).await?;
    Ok(buffer)
}

impl request_response::Codec for DirectoryCodec {
    type Protocol = StreamProtocol;
    type Request = DirectoryRequest;
    type Response = DirectoryResponse;

    fn read_request<T>(
        &mut self,
        _: &StreamProtocol,
        _: &mut T,
    ) -> impl Future<Output = io::Result<DirectoryRequest>> + Send
    where
        T: AsyncRead + Unpin + Send,
    {
        std::future::ready(Err(unsupported()))
    }

    async fn read_response<T>(
        &mut self,
        _: &StreamProtocol,
        io: &mut T,
    ) -> io::Result<DirectoryResponse>
    where
        T: AsyncRead + Unpin + Send,
    {
        let bytes = read_capped(io).await?;
        DirectoryResponse::decode(&bytes).map_err(invalid)
    }

    async fn write_request<T>(
        &mut self,
        _: &StreamProtocol,
        io: &mut T,
        request: DirectoryRequest,
    ) -> io::Result<()>
    where
        T: AsyncWrite + Unpin + Send,
    {
        io.write_all(&request.encode().map_err(invalid)?).await
    }

    fn write_response<T>(
        &mut self,
        _: &StreamProtocol,
        _: &mut T,
        _: DirectoryResponse,
    ) -> impl Future<Output = io::Result<()>> + Send
    where
        T: AsyncWrite + Unpin + Send,
    {
        std::future::ready(Err(unsupported()))
    }
}

#[cfg(test)]
mod tests {
    use libp2p::futures::io::Cursor;
    use pigeon_net::directory::{
        ErrorCode, MAX_DIRECTORY_MESSAGE_BYTES, MAX_SMALL_RESPONSE_BYTES, RecordKind,
    };
    use request_response::Codec as _;

    use super::*;

    #[tokio::test]
    async fn a_request_is_written_as_its_canonical_bytes() {
        let request = DirectoryRequest::FetchRecord {
            kind: RecordKind::IdentityDoc,
            account_id: [7; 32],
        };
        let mut wire = Cursor::new(Vec::new());
        DirectoryCodec
            .write_request(&protocol(), &mut wire, request.clone())
            .await
            .unwrap();
        assert_eq!(DirectoryRequest::decode(&wire.into_inner()), Ok(request));
    }

    #[tokio::test]
    async fn a_response_survives_the_codec() {
        let response = DirectoryResponse::error(ErrorCode::NotFound);
        let mut wire = Cursor::new(response.encode().unwrap());
        let read = DirectoryCodec
            .read_response(&protocol(), &mut wire)
            .await
            .unwrap();
        assert_eq!(read, response);
    }

    #[tokio::test]
    async fn a_small_response_stream_is_read_to_its_own_cap_and_no_further() {
        // An error tag, then far more than an error response may carry.
        let mut stream = vec![0xff; MAX_DIRECTORY_MESSAGE_BYTES * 2];
        stream[0] = 0x32;
        let mut wire = Cursor::new(stream);
        let error = DirectoryCodec
            .read_response(&protocol(), &mut wire)
            .await
            .unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::InvalidData);
        assert_eq!(wire.position(), MAX_SMALL_RESPONSE_BYTES as u64 + 1);
    }

    #[tokio::test]
    async fn a_response_that_starts_with_no_known_byte_is_read_one_byte_and_refused() {
        let mut wire = Cursor::new(vec![0xff; 4096]);
        let error = DirectoryCodec
            .read_response(&protocol(), &mut wire)
            .await
            .unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::InvalidData);
        assert_eq!(wire.position(), 1);
    }

    #[tokio::test]
    async fn the_client_refuses_to_serve_the_protocol() {
        let mut wire = Cursor::new(Vec::new());
        let error = DirectoryCodec
            .read_request(&protocol(), &mut wire)
            .await
            .unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::Unsupported);
        let error = DirectoryCodec
            .write_response(
                &protocol(),
                &mut wire,
                DirectoryResponse::error(ErrorCode::NotFound),
            )
            .await
            .unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::Unsupported);
    }
}
