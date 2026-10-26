// SPDX-License-Identifier: AGPL-3.0-only
//! `libp2p` request-response codecs for `/pigeon/mailbox/1` (ADR 0021 section
//! 2.12, card PS-161), in the node and the client role.
//!
//! One request and one response per stream. Reads are capped at the protocol
//! limit plus one byte *before* anything is buffered or parsed, so a peer can
//! never make the reader allocate more than the limit. `pigeon-proto` then
//! applies the size cap of the request kind, the field checks and the canonical
//! re-encode check, so a message that reaches the service has one encoding.
//!
//! Two roles share that framing, so it exists once:
//!
//! - [`MailboxV1Codec`] is the node side (`pigeon-node`). **A request that
//!   fails any of those checks is not a stream error.** The codec hands the
//!   node a [`WireRequest::Refused`] with the reason, and the node answers the
//!   single `INVALID` code for every [`MailboxV1Error`] (ADR 0021 section 2.5:
//!   the `ErrorCode` comment of `mailbox_v1.proto`), so a client with a bug is
//!   told, and a request cannot look like a dropped connection.
//! - [`MailboxV1ClientCodec`] is the client side (`pigeon-sdk`): it writes
//!   requests as a node reads them and reads the responses. A request stream
//!   it cannot decode stays an error of that stream, as it always was on the
//!   client, which never serves the protocol and so never answers one.
//!
//! The reason a request is refused is logged by kind only: a
//! [`MailboxV1Error`] never carries message content.

use std::io;

use libp2p::{
    StreamProtocol,
    futures::{AsyncRead, AsyncReadExt as _, AsyncWrite, AsyncWriteExt as _},
    request_response,
};
use pigeon_proto::mailbox_v1::{
    MailboxV1Error, PROTOCOL_NAME, Request, Response,
    limits::{MAX_REQUEST_BYTES, MAX_RESPONSE_BYTES},
};

/// The protocol identifier, as a `libp2p` type.
#[must_use]
pub const fn protocol() -> StreamProtocol {
    StreamProtocol::new(PROTOCOL_NAME)
}

/// The node side: codec for [`WireRequest`] and [`Response`].
#[derive(Debug, Default, Clone, Copy)]
pub struct MailboxV1Codec;

/// The client side: codec for [`WireRequest`] and [`Response`], outbound only.
#[derive(Debug, Default, Clone, Copy)]
pub struct MailboxV1ClientCodec;

/// What a request stream held: a request, or the reason it is not one. A client
/// sends the first form only ([`From<Request>`]); the second is what the node
/// reads from a peer that sent something the protocol refuses.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WireRequest {
    /// A validated, canonical request.
    Request(Request),
    /// Bytes that are not one canonical request of the protocol.
    Refused(MailboxV1Error),
}

impl From<Request> for WireRequest {
    fn from(request: Request) -> Self {
        Self::Request(request)
    }
}

impl WireRequest {
    /// The request, or the reason it was refused.
    ///
    /// # Errors
    /// The [`MailboxV1Error`] of a refused request.
    pub fn into_result(self) -> Result<Request, MailboxV1Error> {
        match self {
            Self::Request(request) => Ok(request),
            Self::Refused(error) => Err(error),
        }
    }
}

async fn read_limited<T>(io: &mut T, max: usize) -> io::Result<Vec<u8>>
where
    T: AsyncRead + Unpin + Send,
{
    let mut buf = Vec::new();
    // One byte over the limit is enough for the decoder to reject the message.
    io.take(max as u64 + 1).read_to_end(&mut buf).await?;
    Ok(buf)
}

fn invalid(err: MailboxV1Error) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, err)
}

/// Writes one request; a refused form is never sent, it is what a peer sent.
async fn write_request<T>(io: &mut T, request: WireRequest) -> io::Result<()>
where
    T: AsyncWrite + Unpin + Send,
{
    let request = request.into_result().map_err(invalid)?;
    io.write_all(&request.encode().map_err(invalid)?).await
}

async fn read_response<T>(io: &mut T) -> io::Result<Response>
where
    T: AsyncRead + Unpin + Send,
{
    let bytes = read_limited(io, MAX_RESPONSE_BYTES).await?;
    Response::decode(&bytes).map_err(invalid)
}

async fn write_response<T>(io: &mut T, response: Response) -> io::Result<()>
where
    T: AsyncWrite + Unpin + Send,
{
    io.write_all(&response.encode().map_err(invalid)?).await
}

impl request_response::Codec for MailboxV1Codec {
    type Protocol = StreamProtocol;
    type Request = WireRequest;
    type Response = Response;

    async fn read_request<T>(&mut self, _: &StreamProtocol, io: &mut T) -> io::Result<WireRequest>
    where
        T: AsyncRead + Unpin + Send,
    {
        let bytes = read_limited(io, MAX_REQUEST_BYTES).await?;
        Ok(match Request::decode(&bytes) {
            Ok(request) => WireRequest::Request(request),
            Err(error) => WireRequest::Refused(error),
        })
    }

    async fn read_response<T>(&mut self, _: &StreamProtocol, io: &mut T) -> io::Result<Response>
    where
        T: AsyncRead + Unpin + Send,
    {
        read_response(io).await
    }

    async fn write_request<T>(
        &mut self,
        _: &StreamProtocol,
        io: &mut T,
        request: WireRequest,
    ) -> io::Result<()>
    where
        T: AsyncWrite + Unpin + Send,
    {
        write_request(io, request).await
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
        write_response(io, response).await
    }
}

impl request_response::Codec for MailboxV1ClientCodec {
    type Protocol = StreamProtocol;
    type Request = WireRequest;
    type Response = Response;

    async fn read_request<T>(&mut self, _: &StreamProtocol, io: &mut T) -> io::Result<WireRequest>
    where
        T: AsyncRead + Unpin + Send,
    {
        let bytes = read_limited(io, MAX_REQUEST_BYTES).await?;
        Request::decode(&bytes)
            .map(WireRequest::Request)
            .map_err(invalid)
    }

    async fn read_response<T>(&mut self, _: &StreamProtocol, io: &mut T) -> io::Result<Response>
    where
        T: AsyncRead + Unpin + Send,
    {
        read_response(io).await
    }

    async fn write_request<T>(
        &mut self,
        _: &StreamProtocol,
        io: &mut T,
        request: WireRequest,
    ) -> io::Result<()>
    where
        T: AsyncWrite + Unpin + Send,
    {
        write_request(io, request).await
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
        write_response(io, response).await
    }
}

#[cfg(test)]
mod tests {
    use libp2p::futures::io::Cursor;
    use pigeon_proto::{
        challenge::ChallengeNonce,
        mailbox::MailboxId,
        mailbox_v1::{
            ChallengeRequest, Get, IntroTicket, Put, PutIntro, ReadIntro, RegistrationRecord,
            ReserveIntro, WriteProof,
        },
    };
    use request_response::Codec as _;

    use super::*;

    fn record() -> RegistrationRecord {
        RegistrationRecord {
            mailbox_public_key: [0x05; 33],
            version: 7,
            write_public_key: [0x05; 33],
            signature: [0x11; 64],
        }
    }

    async fn read_back(request: &Request) -> io::Result<Request> {
        let mut wire = Cursor::new(Vec::new());
        MailboxV1Codec
            .write_request(&protocol(), &mut wire, request.clone().into())
            .await?;
        let mut wire = Cursor::new(wire.into_inner());
        let read = MailboxV1Codec.read_request(&protocol(), &mut wire).await?;
        read.into_result().map_err(invalid)
    }

    /// What the node reads from `bytes` sent by a peer: the request, or the
    /// reason it was refused. Never a stream error.
    async fn read_bytes(bytes: Vec<u8>) -> Result<Request, MailboxV1Error> {
        let mut wire = Cursor::new(bytes);
        MailboxV1Codec
            .read_request(&protocol(), &mut wire)
            .await
            .unwrap()
            .into_result()
    }

    #[test]
    fn the_protocol_name_is_mailbox_one() {
        assert_eq!(protocol().as_ref(), "/pigeon/mailbox/1");
    }

    #[tokio::test]
    async fn a_register_survives_the_codec() {
        let request = Request::Register(record());
        assert_eq!(read_back(&request).await.unwrap(), request);
    }

    #[tokio::test]
    async fn a_challenge_and_a_get_survive_the_codec() {
        let mailbox_id = MailboxId::new([3; 32]);
        for request in [
            Request::Challenge(ChallengeRequest::MailboxRead(mailbox_id)),
            Request::Get(Get {
                mailbox_id,
                auth_proof: [9; 64],
                challenge_nonce: ChallengeNonce::new([4; 32]),
            }),
        ] {
            assert_eq!(read_back(&request).await.unwrap(), request);
        }
    }

    #[tokio::test]
    async fn a_response_survives_the_codec() {
        let response = Response::Error(pigeon_proto::mailbox_v1::ErrorCode::Denied);
        let mut wire = Cursor::new(Vec::new());
        MailboxV1Codec
            .write_response(&protocol(), &mut wire, response.clone())
            .await
            .unwrap();
        let mut wire = Cursor::new(wire.into_inner());
        let read = MailboxV1Codec
            .read_response(&protocol(), &mut wire)
            .await
            .unwrap();
        assert_eq!(read, response);
    }

    #[tokio::test]
    async fn an_oversized_request_stream_is_refused_without_reading_it_all() {
        // A stream far longer than the limit: the codec reads limit+1 bytes only.
        let mut wire = Cursor::new(vec![0xFF; MAX_REQUEST_BYTES * 4]);
        let read = MailboxV1Codec
            .read_request(&protocol(), &mut wire)
            .await
            .unwrap();
        assert!(
            matches!(read, WireRequest::Refused(MailboxV1Error::TooLarge { .. })),
            "{read:?}"
        );
        assert_eq!(wire.position(), MAX_REQUEST_BYTES as u64 + 1);
    }

    #[tokio::test]
    async fn an_oversized_response_stream_is_rejected_without_reading_it_all() {
        let mut wire = Cursor::new(vec![0xFF; MAX_RESPONSE_BYTES * 2]);
        let err = MailboxV1Codec
            .read_response(&protocol(), &mut wire)
            .await
            .unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);
        assert_eq!(wire.position(), MAX_RESPONSE_BYTES as u64 + 1);
    }

    #[tokio::test]
    async fn a_register_with_a_trailing_unknown_field_is_not_canonical_and_is_refused() {
        // The record bytes are valid, but one extra byte after the envelope
        // makes the message differ from its own re-encoding.
        let mut bytes = Request::Register(record()).encode().unwrap();
        bytes.extend_from_slice(&[0x78, 0x01]);
        assert_eq!(read_bytes(bytes).await, Err(MailboxV1Error::NotCanonical));
    }

    #[tokio::test]
    async fn a_register_larger_than_its_kind_allows_is_refused_by_size() {
        // A Register followed by an unknown length-delimited field (number 15,
        // 4096 bytes): below the overall cap, above the cap of its kind. The
        // size check runs before the canonical check could name the field.
        let mut bytes = Request::Register(record()).encode().unwrap();
        bytes.extend_from_slice(&[0x7A, 0x80, 0x20]);
        bytes.extend(std::iter::repeat_n(0_u8, 4096));
        assert!(bytes.len() < MAX_REQUEST_BYTES);
        assert!(matches!(
            read_bytes(bytes).await,
            Err(MailboxV1Error::TooLarge { .. })
        ));
    }

    /// PS-497: every decode failure is a refused request the node answers with
    /// `INVALID`, among them a challenge for the intro ticket purpose, which no
    /// client can build and only a hand-made message can carry.
    #[tokio::test]
    async fn a_challenge_for_the_intro_ticket_purpose_is_refused_not_dropped() {
        // MailboxRequest { challenge (3) { purpose (1) = 3, subject (2) = 32 bytes } }
        let mut bytes = vec![0x1A, 0x24, 0x08, 0x03, 0x12, 0x20];
        bytes.extend_from_slice(&[7; 32]);
        assert_eq!(
            read_bytes(bytes).await,
            Err(MailboxV1Error::TicketPurposeNotRequestable)
        );
    }

    #[tokio::test]
    async fn bytes_that_are_not_protobuf_are_refused_as_malformed() {
        assert_eq!(
            read_bytes(vec![0xFF, 0xFF, 0xFF]).await,
            Err(MailboxV1Error::Malformed)
        );
    }

    #[tokio::test]
    async fn a_refused_request_is_never_written() {
        let mut wire = Cursor::new(Vec::new());
        let err = MailboxV1Codec
            .write_request(
                &protocol(),
                &mut wire,
                WireRequest::Refused(MailboxV1Error::NotCanonical),
            )
            .await
            .unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);
        assert_eq!(wire.into_inner(), [] as [u8; 0]);
    }

    /// `bytes` is an envelope with one length-delimited body whose tag fits in
    /// one byte. Returns it with `extra` appended **inside** the body and the
    /// length prefix redone: the shape of a client that sets a field the
    /// message does not have.
    fn with_field_inside_the_body(bytes: &[u8], extra: &[u8]) -> Vec<u8> {
        let (tag, rest) = bytes.split_first().unwrap();
        let (mut length, mut used) = (0_usize, 0_usize);
        for (index, byte) in rest.iter().enumerate() {
            length |= usize::from(byte & 0x7F) << (7 * index);
            used = index + 1;
            if byte & 0x80 == 0 {
                break;
            }
        }
        assert_eq!(rest.len() - used, length, "one body, nothing after it");
        let mut body = rest[used..].to_vec();
        body.extend_from_slice(extra);
        let mut grown = vec![*tag];
        let mut remaining = body.len();
        loop {
            let low = u8::try_from(remaining & 0x7F).unwrap();
            remaining >>= 7;
            if remaining == 0 {
                grown.push(low);
                break;
            }
            grown.push(low | 0x80);
        }
        grown.extend_from_slice(&body);
        grown
    }

    /// PS-515, criterion 1 as narrowed: the intro messages have no replica
    /// field (an intro write never has replica treatment), so a client that
    /// sets one is refused when the request is decoded, before any service sees
    /// it (PS-497: and the node answers `INVALID`). Field 15 stands for any
    /// field the message does not have; the `/0` replica flag is a varint `1`
    /// like this one.
    #[tokio::test]
    async fn an_intro_request_with_a_replica_style_field_is_refused_at_decode() {
        let replica_flag = [0x78, 0x01];
        let requests = [
            Request::ReserveIntro(ReserveIntro {
                account_id: [1; 32],
                device_id: 1,
            }),
            Request::PutIntro(PutIntro {
                account_id: [1; 32],
                device_id: 1,
                ticket: IntroTicket::new([5; 32]),
                blob: vec![0xA5; 5000],
            }),
            Request::ReadIntro(ReadIntro {
                account_id: [1; 32],
                device_id: 1,
                auth_proof: [9; 64],
                challenge_nonce: ChallengeNonce::new([4; 32]),
            }),
        ];
        for request in requests {
            // Control: the same request without the field is accepted.
            assert_eq!(read_back(&request).await.unwrap(), request);
            let bytes = with_field_inside_the_body(&request.encode().unwrap(), &replica_flag);
            assert_eq!(
                read_bytes(bytes).await,
                Err(MailboxV1Error::NotCanonical),
                "{request:?}"
            );
        }
    }

    #[tokio::test]
    async fn a_request_survives_the_client_codec() {
        let request = Request::Put(Put {
            mailbox_id: MailboxId::new([3; 32]),
            blob: vec![1, 2, 3],
            replica: false,
            proof: WriteProof {
                timestamp_ms: 1_700_000_000_000,
                signature: [9; 64],
            },
        });
        let mut wire = Cursor::new(Vec::new());
        MailboxV1ClientCodec
            .write_request(&protocol(), &mut wire, request.clone().into())
            .await
            .unwrap();
        let mut wire = Cursor::new(wire.into_inner());
        let read = MailboxV1ClientCodec
            .read_request(&protocol(), &mut wire)
            .await
            .unwrap();
        assert_eq!(read, WireRequest::Request(request));
    }

    #[tokio::test]
    async fn a_get_request_survives_the_client_codec() {
        let request = Request::Get(Get {
            mailbox_id: MailboxId::new([4; 32]),
            auth_proof: [7; 64],
            challenge_nonce: ChallengeNonce::new([5; 32]),
        });
        let mut wire = Cursor::new(Vec::new());
        MailboxV1ClientCodec
            .write_request(&protocol(), &mut wire, request.clone().into())
            .await
            .unwrap();
        let mut wire = Cursor::new(wire.into_inner());
        let read = MailboxV1ClientCodec
            .read_request(&protocol(), &mut wire)
            .await
            .unwrap();
        assert_eq!(read, WireRequest::Request(request));
    }

    #[test]
    fn the_protocol_is_the_v1_name_and_never_the_v0_one() {
        assert_eq!(protocol().as_ref(), "/pigeon/mailbox/1");
    }

    #[tokio::test]
    async fn a_client_oversized_response_stream_is_rejected_without_reading_it_all() {
        let mut wire = Cursor::new(vec![0xFF; MAX_RESPONSE_BYTES * 2]);
        let err = MailboxV1ClientCodec
            .read_response(&protocol(), &mut wire)
            .await
            .unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);
        assert_eq!(wire.position(), MAX_RESPONSE_BYTES as u64 + 1);
    }

    /// The client never serves the protocol, so a request stream a peer sends
    /// it stays an error of that stream, as it was before the move.
    #[tokio::test]
    async fn a_client_request_that_does_not_decode_is_a_stream_error() {
        let mut wire = Cursor::new(vec![0xFF, 0xFF, 0xFF]);
        let err = MailboxV1ClientCodec
            .read_request(&protocol(), &mut wire)
            .await
            .unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);
    }
}
