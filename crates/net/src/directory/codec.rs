// SPDX-License-Identifier: AGPL-3.0-only
//! `libp2p` request-response codecs for `/pigeon/directory/0` (ADR 0014
//! section 2.1, card PS-161).
//!
//! One request and one response per stream. A stream is read **up to the cap
//! of the message it carries**, chosen from its first byte
//! ([`request_cap`] or
//! [`response_cap`]), plus one byte, before
//! anything is buffered or parsed: a fetch request is never read past 129
//! bytes, and a stream that starts with a byte no message starts with is not
//! read further. A message over its cap is an error of the stream (nothing is
//! answered); a message that fits but is not valid is delivered as
//! [`DirectoryRequest::Unreadable`] so that it is answered `INVALID`.
//!
//! Two roles share that framing, so it exists once:
//!
//! - [`DirectoryCodec`] is the node side (`pigeon-node`): it reads requests and
//!   writes responses.
//! - [`DirectoryClientCodec`] is the client side (`pigeon-sdk`): it writes
//!   requests and reads responses, and refuses to serve the protocol. The
//!   client swarm never announces inbound support, so reading a request or
//!   writing a response is refused as unsupported.

use std::{future::Future, io};

use crate::directory::{
    DirectoryRequest, DirectoryResponse, DirectoryWireError, PROTOCOL_NAME, request_cap,
    response_cap,
};
use libp2p::{
    StreamProtocol,
    futures::{AsyncRead, AsyncReadExt as _, AsyncWrite, AsyncWriteExt as _},
    request_response,
};

/// The protocol identifier, as a `libp2p` type.
#[must_use]
pub const fn protocol() -> StreamProtocol {
    StreamProtocol::new(PROTOCOL_NAME)
}

/// The node side: codec for [`DirectoryRequest`] and [`DirectoryResponse`].
#[derive(Debug, Default, Clone, Copy)]
pub struct DirectoryCodec;

/// The client side: codec for [`DirectoryRequest`] and [`DirectoryResponse`],
/// outbound only.
#[derive(Debug, Default, Clone, Copy)]
pub struct DirectoryClientCodec;

/// Reads one message: its first byte, then at most the cap of that kind of
/// message plus one more byte (enough for the decoder to refuse it).
async fn read_capped<T>(
    io: &mut T,
    cap_of: fn(u8) -> Result<usize, DirectoryWireError>,
) -> io::Result<Vec<u8>>
where
    T: AsyncRead + Unpin + Send,
{
    let mut first = [0_u8; 1];
    if io.read(&mut first).await? == 0 {
        return Ok(Vec::new());
    }
    let Ok(cap) = cap_of(first[0]) else {
        // No message starts with this byte: the decoder says so from one byte.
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

fn invalid(error: DirectoryWireError) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, error)
}

fn unsupported() -> io::Error {
    io::Error::new(
        io::ErrorKind::Unsupported,
        "the client does not serve /pigeon/directory/0",
    )
}

impl request_response::Codec for DirectoryCodec {
    type Protocol = StreamProtocol;
    type Request = DirectoryRequest;
    type Response = DirectoryResponse;

    async fn read_request<T>(
        &mut self,
        _: &StreamProtocol,
        io: &mut T,
    ) -> io::Result<DirectoryRequest>
    where
        T: AsyncRead + Unpin + Send,
    {
        let bytes = read_capped(io, request_cap).await?;
        DirectoryRequest::decode_or_unreadable(&bytes).map_err(invalid)
    }

    async fn read_response<T>(
        &mut self,
        _: &StreamProtocol,
        io: &mut T,
    ) -> io::Result<DirectoryResponse>
    where
        T: AsyncRead + Unpin + Send,
    {
        let bytes = read_capped(io, response_cap).await?;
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

    async fn write_response<T>(
        &mut self,
        _: &StreamProtocol,
        io: &mut T,
        response: DirectoryResponse,
    ) -> io::Result<()>
    where
        T: AsyncWrite + Unpin + Send,
    {
        io.write_all(&response.encode().map_err(invalid)?).await
    }
}

impl request_response::Codec for DirectoryClientCodec {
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
        let bytes = read_capped(io, response_cap).await?;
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
    use crate::directory::{
        ErrorCode, MAX_DIRECTORY_MESSAGE_BYTES, MAX_FETCH_REQUEST_BYTES, MAX_SMALL_RESPONSE_BYTES,
        RecordKind,
    };
    use libp2p::futures::io::Cursor;
    use request_response::Codec as _;

    use super::*;

    fn fetch_request() -> DirectoryRequest {
        DirectoryRequest::FetchRecord {
            kind: RecordKind::Profile,
            account_id: [7; 32],
        }
    }

    #[tokio::test]
    async fn a_request_survives_the_codec() {
        let mut wire = Cursor::new(Vec::new());
        DirectoryCodec
            .write_request(&protocol(), &mut wire, fetch_request())
            .await
            .unwrap();
        let mut wire = Cursor::new(wire.into_inner());
        let read = DirectoryCodec
            .read_request(&protocol(), &mut wire)
            .await
            .unwrap();
        assert_eq!(read, fetch_request());
    }

    #[tokio::test]
    async fn a_response_survives_the_codec() {
        let response = DirectoryResponse::stale(4);
        let mut wire = Cursor::new(Vec::new());
        DirectoryCodec
            .write_response(&protocol(), &mut wire, response.clone())
            .await
            .unwrap();
        let mut wire = Cursor::new(wire.into_inner());
        let read = DirectoryCodec
            .read_response(&protocol(), &mut wire)
            .await
            .unwrap();
        assert_eq!(read, response);
    }

    #[tokio::test]
    async fn a_fetch_request_stream_is_read_to_its_own_cap_and_no_further() {
        // A fetch tag, then far more than a fetch may carry.
        let mut stream = vec![0xff; MAX_DIRECTORY_MESSAGE_BYTES * 2];
        stream[0] = 0x12;
        let mut wire = Cursor::new(stream);
        let error = DirectoryCodec
            .read_request(&protocol(), &mut wire)
            .await
            .unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::InvalidData);
        assert_eq!(wire.position(), MAX_FETCH_REQUEST_BYTES as u64 + 1);
    }

    #[tokio::test]
    async fn a_publish_request_stream_is_read_to_the_stream_cap_and_no_further() {
        let mut stream = vec![0xff; MAX_DIRECTORY_MESSAGE_BYTES * 2];
        stream[0] = 0x0a;
        let mut wire = Cursor::new(stream);
        let error = DirectoryCodec
            .read_request(&protocol(), &mut wire)
            .await
            .unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::InvalidData);
        assert_eq!(wire.position(), MAX_DIRECTORY_MESSAGE_BYTES as u64 + 1);
    }

    #[tokio::test]
    async fn a_stream_that_starts_with_no_known_byte_is_read_one_byte_and_answered_invalid() {
        let mut wire = Cursor::new(vec![0xff; 4096]);
        let read = DirectoryCodec
            .read_request(&protocol(), &mut wire)
            .await
            .unwrap();
        assert_eq!(
            read,
            DirectoryRequest::Unreadable(DirectoryWireError::UnknownBody)
        );
        assert_eq!(wire.position(), 1);
    }

    #[tokio::test]
    async fn an_empty_stream_is_an_unreadable_request() {
        let mut wire = Cursor::new(Vec::new());
        let read = DirectoryCodec
            .read_request(&protocol(), &mut wire)
            .await
            .unwrap();
        assert!(matches!(read, DirectoryRequest::Unreadable(_)));
    }

    #[tokio::test]
    async fn an_oversized_response_stream_is_rejected_without_reading_it_all() {
        let mut stream = vec![0xff; MAX_DIRECTORY_MESSAGE_BYTES * 2];
        stream[0] = 0x32;
        let mut wire = Cursor::new(stream);
        let error = DirectoryCodec
            .read_response(&protocol(), &mut wire)
            .await
            .unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::InvalidData);
        assert_eq!(wire.position(), 129);
    }

    #[tokio::test]
    async fn an_unreadable_request_is_not_written() {
        let mut wire = Cursor::new(Vec::new());
        let error = DirectoryCodec
            .write_request(
                &protocol(),
                &mut wire,
                DirectoryRequest::Unreadable(DirectoryWireError::Malformed),
            )
            .await
            .unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::InvalidData);
        assert_eq!(wire.into_inner(), [] as [u8; 0]);
    }

    #[tokio::test]
    async fn code_10_network_not_listed_round_trips_through_the_codec() {
        let response = DirectoryResponse::error(ErrorCode::NetworkNotListed);
        let mut wire = Cursor::new(Vec::new());
        DirectoryCodec
            .write_response(&protocol(), &mut wire, response.clone())
            .await
            .unwrap();
        let mut wire = Cursor::new(wire.into_inner());
        assert_eq!(
            DirectoryCodec
                .read_response(&protocol(), &mut wire)
                .await
                .unwrap(),
            response
        );
    }

    #[tokio::test]
    async fn a_refused_code_written_by_the_node_reads_back_unchanged() {
        let response = DirectoryResponse::error(ErrorCode::RegistrationClosed);
        let mut wire = Cursor::new(Vec::new());
        DirectoryCodec
            .write_response(&protocol(), &mut wire, response.clone())
            .await
            .unwrap();
        let mut wire = Cursor::new(wire.into_inner());
        assert_eq!(
            DirectoryCodec
                .read_response(&protocol(), &mut wire)
                .await
                .unwrap(),
            response
        );
    }

    #[tokio::test]
    async fn a_request_is_written_as_its_canonical_bytes() {
        let request = DirectoryRequest::FetchRecord {
            kind: RecordKind::IdentityDoc,
            account_id: [7; 32],
        };
        let mut wire = Cursor::new(Vec::new());
        DirectoryClientCodec
            .write_request(&protocol(), &mut wire, request.clone())
            .await
            .unwrap();
        assert_eq!(DirectoryRequest::decode(&wire.into_inner()), Ok(request));
    }

    #[tokio::test]
    async fn a_client_response_survives_the_codec() {
        let response = DirectoryResponse::error(ErrorCode::NotFound);
        let mut wire = Cursor::new(response.encode().unwrap());
        let read = DirectoryClientCodec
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
        let error = DirectoryClientCodec
            .read_response(&protocol(), &mut wire)
            .await
            .unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::InvalidData);
        assert_eq!(wire.position(), MAX_SMALL_RESPONSE_BYTES as u64 + 1);
    }

    #[tokio::test]
    async fn a_response_that_starts_with_no_known_byte_is_read_one_byte_and_refused() {
        let mut wire = Cursor::new(vec![0xff; 4096]);
        let error = DirectoryClientCodec
            .read_response(&protocol(), &mut wire)
            .await
            .unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::InvalidData);
        assert_eq!(wire.position(), 1);
    }

    #[tokio::test]
    async fn a_record_response_stream_is_read_to_the_stream_cap_and_no_further() {
        // A `fetch_record` response tag, then far more than one may carry.
        let mut stream = vec![0xff; MAX_DIRECTORY_MESSAGE_BYTES * 2];
        stream[0] = 0x12;
        let mut wire = Cursor::new(stream);
        let error = DirectoryCodec
            .read_response(&protocol(), &mut wire)
            .await
            .unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::InvalidData);
        assert_eq!(wire.position(), MAX_DIRECTORY_MESSAGE_BYTES as u64 + 1);
    }

    #[tokio::test]
    async fn an_empty_response_stream_is_refused() {
        let mut wire = Cursor::new(Vec::new());
        let error = DirectoryCodec
            .read_response(&protocol(), &mut wire)
            .await
            .unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::InvalidData);
    }

    #[tokio::test]
    async fn a_client_record_response_stream_is_read_to_the_stream_cap_and_no_further() {
        // The client reads the record answer the node writes, under the same cap.
        let mut stream = vec![0xff; MAX_DIRECTORY_MESSAGE_BYTES * 2];
        stream[0] = 0x12;
        let mut wire = Cursor::new(stream);
        let error = DirectoryClientCodec
            .read_response(&protocol(), &mut wire)
            .await
            .unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::InvalidData);
        assert_eq!(wire.position(), MAX_DIRECTORY_MESSAGE_BYTES as u64 + 1);
    }

    #[tokio::test]
    async fn a_client_empty_response_stream_is_refused() {
        let mut wire = Cursor::new(Vec::new());
        let error = DirectoryClientCodec
            .read_response(&protocol(), &mut wire)
            .await
            .unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::InvalidData);
    }

    #[tokio::test]
    async fn the_client_refuses_to_serve_the_protocol() {
        let mut wire = Cursor::new(Vec::new());
        let error = DirectoryClientCodec
            .read_request(&protocol(), &mut wire)
            .await
            .unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::Unsupported);
        let error = DirectoryClientCodec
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
