// SPDX-License-Identifier: AGPL-3.0-only
//! `libp2p` request-response codecs for `/pigeon/directory/0` (ADR 0014
//! section 2.1, card PS-161), in the node and the client role.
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
//!
//! **Memory.** The node codec holds a [`ByteBudget`] of bytes in flight (PS-1215,
//! ADR 0021 section 2.14, holder SL-HOLD-PS1215 P5): after the first byte of a
//! request it reserves the cap that byte names, and a request that does not fit
//! is refused as [`DirectoryNodeRequest::OverBudget`] before any other byte is
//! read. The reserve rides in the [`DirectoryNodeRequest`] the node receives and
//! returns to the budget when that value is dropped, whatever the way it ends.
//! The answers carry what holds them in the response budget the same way
//! ([`DirectoryAnswer`]). The client codec has no budget: it reads the response
//! of its own request, which it asked for.

use std::{future::Future, io, sync::Arc};

use crate::{
    budget::{ByteBudget, Reserve},
    directory::{
        DirectoryRequest, DirectoryResponse, DirectoryWireError, PROTOCOL_NAME, request_cap,
        response_cap,
    },
};
use libp2p::{
    StreamProtocol,
    futures::{AsyncRead, AsyncReadExt as _, AsyncWrite, AsyncWriteExt as _},
    request_response,
};

pub use super::held::{DirectoryAnswer, DirectoryNodeRequest};

/// The protocol identifier, as a `libp2p` type.
#[must_use]
pub const fn protocol() -> StreamProtocol {
    StreamProtocol::new(PROTOCOL_NAME)
}

/// The node side: codec for [`DirectoryNodeRequest`] and [`DirectoryAnswer`].
///
/// It has no `Default`: every codec of the node is built with the read budget
/// it reserves from ([`DirectoryCodec::new`]), so a swarm cannot be built that
/// reads requests without one. `libp2p` clones the codec for every connection
/// and every stream; the clones share the one budget.
#[derive(Debug, Clone)]
pub struct DirectoryCodec {
    read_budget: Arc<ByteBudget>,
}

impl DirectoryCodec {
    /// A codec that reserves the requests it reads from `read_budget`.
    #[must_use]
    pub const fn new(read_budget: Arc<ByteBudget>) -> Self {
        Self { read_budget }
    }
}

/// The client side: codec for [`DirectoryRequest`] and [`DirectoryResponse`],
/// outbound only.
#[derive(Debug, Default, Clone, Copy)]
pub struct DirectoryClientCodec;

/// What [`read_capped_within`] took from a stream.
enum Admitted {
    /// The message bytes (empty for an empty stream) and the reserve that holds
    /// them in the budget (`None` for a stream that held no more than its first
    /// byte, which no budget counts).
    Read {
        bytes: Vec<u8>,
        reserve: Option<Reserve>,
    },
    /// The cap named by the first byte does not fit the budget: nothing but
    /// that byte was read.
    OverBudget,
}

/// The first byte of the message, or `None` for a stream that ended before it.
async fn read_first<T>(io: &mut T) -> io::Result<Option<u8>>
where
    T: AsyncRead + Unpin + Send,
{
    let mut first = [0_u8; 1];
    if io.read(&mut first).await? == 0 {
        return Ok(None);
    }
    Ok(Some(first[0]))
}

/// The rest of the message after `first`: at most `cap` more bytes, so `cap + 1`
/// in all (`cap` is the largest message, one more refuses it).
async fn read_rest<T>(io: &mut T, first: u8, cap: usize) -> io::Result<Vec<u8>>
where
    T: AsyncRead + Unpin + Send,
{
    // Fail closed: a cap that does not fit the reader's width is an error of
    // the stream, never "no limit".
    let rest = u64::try_from(cap)
        .map_err(|_| invalid(DirectoryWireError::TooLarge { len: cap, max: cap }))?;
    let mut buffer = vec![first];
    io.take(rest).read_to_end(&mut buffer).await?;
    Ok(buffer)
}

/// Reads one message: its first byte, then at most the cap of that kind of
/// message plus one more byte (enough for the decoder to refuse it). A first
/// byte that starts no message is not read past: the decoder says so from one
/// byte.
async fn read_capped<T>(
    io: &mut T,
    cap_of: fn(u8) -> Result<usize, DirectoryWireError>,
) -> io::Result<Vec<u8>>
where
    T: AsyncRead + Unpin + Send,
{
    let Some(first) = read_first(io).await? else {
        return Ok(Vec::new());
    };
    let Ok(cap) = cap_of(first) else {
        return Ok(vec![first]);
    };
    read_rest(io, first, cap).await
}

/// Like [`read_capped`], with the cap of the message reserved in `budget`
/// **between the first byte and every other byte** (PS-1215, holder
/// SL-HOLD-PS1215 P5): a request that does not fit the budget is refused after
/// its first byte and before any body byte is read, at the cost of one byte and
/// one atomic operation. The reserve is of the cap, the most the message may
/// be, not of what it turns out to be: the cap is what the buffer is allowed to
/// grow to. It is held by the returned value and by nothing else, so a read
/// that fails or whose future is dropped gives it back.
async fn read_capped_within<T>(
    io: &mut T,
    cap_of: fn(u8) -> Result<usize, DirectoryWireError>,
    budget: &Arc<ByteBudget>,
) -> io::Result<Admitted>
where
    T: AsyncRead + Unpin + Send,
{
    let Some(first) = read_first(io).await? else {
        return Ok(Admitted::Read {
            bytes: Vec::new(),
            reserve: None,
        });
    };
    let Ok(cap) = cap_of(first) else {
        return Ok(Admitted::Read {
            bytes: vec![first],
            reserve: None,
        });
    };
    let Some(reserve) = budget.try_acquire(cap) else {
        return Ok(Admitted::OverBudget);
    };
    let bytes = read_rest(io, first, cap).await?;
    Ok(Admitted::Read {
        bytes,
        reserve: Some(reserve),
    })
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
    type Request = DirectoryNodeRequest;
    type Response = DirectoryAnswer;

    async fn read_request<T>(
        &mut self,
        _: &StreamProtocol,
        io: &mut T,
    ) -> io::Result<DirectoryNodeRequest>
    where
        T: AsyncRead + Unpin + Send,
    {
        match read_capped_within(io, request_cap, &self.read_budget).await? {
            Admitted::OverBudget => Ok(DirectoryNodeRequest::OverBudget),
            Admitted::Read { bytes, reserve } => {
                let request = DirectoryRequest::decode_or_unreadable(&bytes).map_err(invalid)?;
                // The bytes are gone: a request that is not one holds nothing.
                let reserve = match request {
                    DirectoryRequest::Unreadable(_) => None,
                    _ => reserve,
                };
                Ok(DirectoryNodeRequest::Wire { request, reserve })
            }
        }
    }

    async fn read_response<T>(
        &mut self,
        _: &StreamProtocol,
        io: &mut T,
    ) -> io::Result<DirectoryAnswer>
    where
        T: AsyncRead + Unpin + Send,
    {
        let bytes = read_capped(io, response_cap).await?;
        DirectoryResponse::decode(&bytes)
            .map(DirectoryAnswer::received)
            .map_err(invalid)
    }

    async fn write_request<T>(
        &mut self,
        _: &StreamProtocol,
        io: &mut T,
        request: DirectoryNodeRequest,
    ) -> io::Result<()>
    where
        T: AsyncWrite + Unpin + Send,
    {
        match request {
            DirectoryNodeRequest::Wire { request, .. } => {
                io.write_all(&request.encode().map_err(invalid)?).await
            }
            // Only a read produces this form; it is never a message.
            DirectoryNodeRequest::OverBudget => Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "a request that was over the budget is not a message",
            )),
        }
    }

    async fn write_response<T>(
        &mut self,
        _: &StreamProtocol,
        io: &mut T,
        answer: DirectoryAnswer,
    ) -> io::Result<()>
    where
        T: AsyncWrite + Unpin + Send,
    {
        // The hold stays in this scope: it is released when the write ends or
        // when the future is dropped (a timeout, a reset), never earlier.
        let (response, _hold) = answer.into_parts();
        // The response is dropped once it is encoded: while the write waits on a
        // reader that does not read, the answer exists once, as the encoded
        // bytes, which is what the hold reserved (ADR 0021 section 2.14).
        let encoded = response.encode().map_err(invalid)?;
        drop(response);
        io.write_all(&encoded).await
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

/// A node codec whose budget no test fills: the tests of the framing are not
/// the tests of the budget (`tests::read_budget`).
#[cfg(test)]
fn node_codec() -> DirectoryCodec {
    DirectoryCodec::new(ByteBudget::new(1 << 40))
}

/// The request of what the node codec read, for a read that has a budget to
/// spare.
#[cfg(test)]
fn request_of(read: DirectoryNodeRequest) -> DirectoryRequest {
    match read {
        DirectoryNodeRequest::Wire { request, .. } => request,
        DirectoryNodeRequest::OverBudget => panic!("a budget nothing fills was over"),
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

    fn answer_of(response: DirectoryResponse) -> DirectoryAnswer {
        DirectoryAnswer::held(response, ())
    }

    fn fetch_request() -> DirectoryRequest {
        DirectoryRequest::FetchRecord {
            kind: RecordKind::Profile,
            account_id: [7; 32],
        }
    }

    #[tokio::test]
    async fn a_request_survives_the_codec() {
        let mut wire = Cursor::new(Vec::new());
        node_codec()
            .write_request(&protocol(), &mut wire, fetch_request().into())
            .await
            .unwrap();
        let mut wire = Cursor::new(wire.into_inner());
        let read = node_codec()
            .read_request(&protocol(), &mut wire)
            .await
            .unwrap();
        assert_eq!(request_of(read), fetch_request());
    }

    #[tokio::test]
    async fn a_response_survives_the_codec() {
        let response = DirectoryResponse::stale(4);
        let mut wire = Cursor::new(Vec::new());
        node_codec()
            .write_response(&protocol(), &mut wire, answer_of(response.clone()))
            .await
            .unwrap();
        let mut wire = Cursor::new(wire.into_inner());
        let read = node_codec()
            .read_response(&protocol(), &mut wire)
            .await
            .unwrap();
        assert_eq!(read.into_response(), response);
    }

    #[tokio::test]
    async fn a_fetch_request_stream_is_read_to_its_own_cap_and_no_further() {
        // A fetch tag, then far more than a fetch may carry.
        let mut stream = vec![0xff; MAX_DIRECTORY_MESSAGE_BYTES * 2];
        stream[0] = 0x12;
        let mut wire = Cursor::new(stream);
        let error = node_codec()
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
        let error = node_codec()
            .read_request(&protocol(), &mut wire)
            .await
            .unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::InvalidData);
        assert_eq!(wire.position(), MAX_DIRECTORY_MESSAGE_BYTES as u64 + 1);
    }

    #[tokio::test]
    async fn a_stream_that_starts_with_no_known_byte_is_read_one_byte_and_answered_invalid() {
        let mut wire = Cursor::new(vec![0xff; 4096]);
        let read = node_codec()
            .read_request(&protocol(), &mut wire)
            .await
            .unwrap();
        assert_eq!(
            request_of(read),
            DirectoryRequest::Unreadable(DirectoryWireError::UnknownBody)
        );
        assert_eq!(wire.position(), 1);
    }

    #[tokio::test]
    async fn an_empty_stream_is_an_unreadable_request() {
        let mut wire = Cursor::new(Vec::new());
        let read = node_codec()
            .read_request(&protocol(), &mut wire)
            .await
            .unwrap();
        assert!(matches!(request_of(read), DirectoryRequest::Unreadable(_)));
    }

    #[tokio::test]
    async fn an_oversized_response_stream_is_rejected_without_reading_it_all() {
        let mut stream = vec![0xff; MAX_DIRECTORY_MESSAGE_BYTES * 2];
        stream[0] = 0x32;
        let mut wire = Cursor::new(stream);
        let error = node_codec()
            .read_response(&protocol(), &mut wire)
            .await
            .unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::InvalidData);
        assert_eq!(wire.position(), 129);
    }

    #[tokio::test]
    async fn an_unreadable_request_is_not_written() {
        let mut wire = Cursor::new(Vec::new());
        let error = node_codec()
            .write_request(
                &protocol(),
                &mut wire,
                DirectoryRequest::Unreadable(DirectoryWireError::Malformed).into(),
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
        node_codec()
            .write_response(&protocol(), &mut wire, answer_of(response.clone()))
            .await
            .unwrap();
        let mut wire = Cursor::new(wire.into_inner());
        assert_eq!(
            node_codec()
                .read_response(&protocol(), &mut wire)
                .await
                .unwrap()
                .into_response(),
            response
        );
    }

    #[tokio::test]
    async fn a_refused_code_written_by_the_node_reads_back_unchanged() {
        let response = DirectoryResponse::error(ErrorCode::RegistrationClosed);
        let mut wire = Cursor::new(Vec::new());
        node_codec()
            .write_response(&protocol(), &mut wire, answer_of(response.clone()))
            .await
            .unwrap();
        let mut wire = Cursor::new(wire.into_inner());
        assert_eq!(
            node_codec()
                .read_response(&protocol(), &mut wire)
                .await
                .unwrap()
                .into_response(),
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
        let error = node_codec()
            .read_response(&protocol(), &mut wire)
            .await
            .unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::InvalidData);
        assert_eq!(wire.position(), MAX_DIRECTORY_MESSAGE_BYTES as u64 + 1);
    }

    #[tokio::test]
    async fn an_empty_response_stream_is_refused() {
        let mut wire = Cursor::new(Vec::new());
        let error = node_codec()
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
