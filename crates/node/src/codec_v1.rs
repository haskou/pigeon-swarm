// SPDX-License-Identifier: AGPL-3.0-only
//! `libp2p` request-response codec for `/pigeon/mailbox/1` (ADR 0021 section
//! 2.12).
//!
//! One request and one response per stream. Reads are capped at the protocol
//! limit plus one byte *before* anything is buffered or parsed, so a peer can
//! never make the node allocate more than the limit. `pigeon-proto` then
//! applies the size cap of the request kind, the field checks and the canonical
//! re-encode check, so a message that reaches the service has one encoding.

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

/// Codec for the [`Request`] and [`Response`] of `/pigeon/mailbox/1`.
#[derive(Debug, Default, Clone, Copy)]
pub struct MailboxV1Codec;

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

impl request_response::Codec for MailboxV1Codec {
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
    use pigeon_proto::{
        challenge::ChallengeNonce,
        mailbox::MailboxId,
        mailbox_v1::{
            ChallengeRequest, Get, IntroTicket, PutIntro, ReadIntro, RegistrationRecord,
            ReserveIntro,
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
            .write_request(&protocol(), &mut wire, request.clone())
            .await?;
        let mut wire = Cursor::new(wire.into_inner());
        MailboxV1Codec.read_request(&protocol(), &mut wire).await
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
    async fn an_oversized_request_stream_is_rejected_without_reading_it_all() {
        // A stream far longer than the limit: the codec reads limit+1 bytes only.
        let mut wire = Cursor::new(vec![0xFF; MAX_REQUEST_BYTES * 4]);
        let err = MailboxV1Codec
            .read_request(&protocol(), &mut wire)
            .await
            .unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);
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
        let mut wire = Cursor::new(bytes);
        let err = MailboxV1Codec
            .read_request(&protocol(), &mut wire)
            .await
            .unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);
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
        let mut wire = Cursor::new(bytes);
        let err = MailboxV1Codec
            .read_request(&protocol(), &mut wire)
            .await
            .unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);
        let cause = err
            .get_ref()
            .and_then(|cause| cause.downcast_ref::<MailboxV1Error>());
        assert!(
            matches!(cause, Some(MailboxV1Error::TooLarge { .. })),
            "{cause:?}"
        );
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
    /// it. Field 15 stands for any field the message does not have; the `/0`
    /// replica flag is a varint `1` like this one.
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
            let mut wire = Cursor::new(bytes);
            let err = MailboxV1Codec
                .read_request(&protocol(), &mut wire)
                .await
                .unwrap_err();
            assert_eq!(err.kind(), io::ErrorKind::InvalidData, "{request:?}");
            let cause = err
                .get_ref()
                .and_then(|cause| cause.downcast_ref::<MailboxV1Error>());
            assert!(
                matches!(cause, Some(MailboxV1Error::NotCanonical)),
                "{cause:?}"
            );
        }
    }
}
