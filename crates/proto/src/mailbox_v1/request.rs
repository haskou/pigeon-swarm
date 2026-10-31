// SPDX-License-Identifier: AGPL-3.0-only
//! Validation and protobuf mapping of the `/pigeon/mailbox/1` requests.
//!
//! Decoding checks, in this order: the overall size cap, the first byte (the
//! tag of a body field, which names the variant and so its size cap, before
//! protobuf reads anything), the protobuf and every field (exact lengths,
//! device id as received, challenge purpose), the per-variant size cap again
//! for the body protobuf kept, then that the message re-encodes to exactly
//! the received bytes. Encoding validates first.

use prost::Message as _;

use super::{
    ChallengePurpose, ChallengeRequest, CloseLinking, ConfirmLinkingIntro, FetchLinkingBundle, Get,
    IntroBlobNames, IntroQueueKey, IntroTicket, LinkingBundleBytes, MailboxField, MailboxV1Error,
    Put, PutIntro, ReadIntro, RegistrationRecord, Request, ReserveIntro, WriteProof, check_blob,
    check_len, decode_canonical, device_id_from_wire, exact,
    limits::{
        MAX_CHALLENGE_REQUEST_BYTES, MAX_CLOSE_LINKING_REQUEST_BYTES,
        MAX_CONFIRM_LINKING_INTRO_REQUEST_BYTES, MAX_FETCH_LINKING_BUNDLE_REQUEST_BYTES,
        MAX_GET_REQUEST_BYTES, MAX_PUBLISH_LINKING_BUNDLE_REQUEST_BYTES,
        MAX_PUT_INTRO_REQUEST_BYTES, MAX_PUT_REQUEST_BYTES, MAX_READ_INTRO_REQUEST_BYTES,
        MAX_REGISTER_REQUEST_BYTES, MAX_REQUEST_BYTES, MAX_RESERVE_INTRO_REQUEST_BYTES,
    },
    wire,
};
use crate::{challenge::ChallengeNonce, mailbox_id::MailboxId};

fn mailbox_id(bytes: &[u8]) -> Result<MailboxId, MailboxV1Error> {
    exact(bytes, MailboxField::MailboxId).map(MailboxId::new)
}

fn nonce(bytes: &[u8]) -> Result<ChallengeNonce, MailboxV1Error> {
    exact(bytes, MailboxField::ChallengeNonce).map(ChallengeNonce::new)
}

impl Request {
    /// Checks the content limits the types do not carry: the blob size. The
    /// names of a confirm are checked by their type, [`IntroBlobNames`].
    ///
    /// # Errors
    /// The first violated limit.
    pub fn validate(&self) -> Result<(), MailboxV1Error> {
        match self {
            Self::Put(put) => check_blob(&put.blob),
            Self::PutIntro(put_intro) => check_blob(&put_intro.blob),
            Self::Get(_)
            | Self::Challenge(_)
            | Self::Register(_)
            | Self::ReserveIntro(_)
            | Self::ReadIntro(_)
            | Self::PublishLinkingBundle(_)
            | Self::FetchLinkingBundle(_)
            | Self::CloseLinking(_)
            | Self::ConfirmLinkingIntro(_) => Ok(()),
        }
    }

    /// The largest encoding this variant can have. Decoding checks it after
    /// parsing, because the overall request cap only bounds the biggest
    /// variant (a blob) and protobuf skips unknown fields silently.
    pub(super) const fn max_encoded_bytes(&self) -> usize {
        match self {
            Self::Put(_) => MAX_PUT_REQUEST_BYTES,
            Self::PutIntro(_) => MAX_PUT_INTRO_REQUEST_BYTES,
            Self::Get(_) => MAX_GET_REQUEST_BYTES,
            Self::Challenge(_) => MAX_CHALLENGE_REQUEST_BYTES,
            Self::Register(_) => MAX_REGISTER_REQUEST_BYTES,
            Self::ReserveIntro(_) => MAX_RESERVE_INTRO_REQUEST_BYTES,
            Self::ReadIntro(_) => MAX_READ_INTRO_REQUEST_BYTES,
            Self::PublishLinkingBundle(_) => MAX_PUBLISH_LINKING_BUNDLE_REQUEST_BYTES,
            Self::FetchLinkingBundle(_) => MAX_FETCH_LINKING_BUNDLE_REQUEST_BYTES,
            Self::CloseLinking(_) => MAX_CLOSE_LINKING_REQUEST_BYTES,
            Self::ConfirmLinkingIntro(_) => MAX_CONFIRM_LINKING_INTRO_REQUEST_BYTES,
        }
    }

    /// Encodes after validating.
    ///
    /// # Errors
    /// The first violated limit.
    pub fn encode(&self) -> Result<Vec<u8>, MailboxV1Error> {
        self.validate()?;
        Ok(wire::MailboxRequest {
            body: Some(self.to_wire_body()),
        }
        .encode_to_vec())
    }

    fn to_wire_body(&self) -> wire::mailbox_request::Body {
        use wire::mailbox_request::Body;
        match self {
            Self::Put(put) => Body::Put(wire::PutRequest {
                mailbox_id: put.mailbox_id.as_bytes().to_vec(),
                blob: put.blob.clone(),
                replica: put.replica,
                timestamp_ms: put.proof.timestamp_ms,
                signature: put.proof.signature.to_vec(),
            }),
            Self::Get(get) => Body::Get(wire::GetRequest {
                mailbox_id: get.mailbox_id.as_bytes().to_vec(),
                auth_proof: get.auth_proof.to_vec(),
                challenge_nonce: get.challenge_nonce.as_bytes().to_vec(),
            }),
            Self::Challenge(challenge) => Body::Challenge(wire::ChallengeRequest {
                purpose: challenge.purpose().to_wire() as i32,
                subject: challenge.subject().to_vec(),
            }),
            Self::Register(record) => Body::Register(wire::RegisterRequest {
                record: Some(record.to_wire()),
            }),
            Self::ReserveIntro(reserve) => Body::ReserveIntro(wire::ReserveIntroRequest {
                account_id: reserve.account_id.to_vec(),
                device_id: u32::from(reserve.device_id),
            }),
            Self::PutIntro(put_intro) => Body::PutIntro(wire::PutIntroRequest {
                account_id: put_intro.account_id.to_vec(),
                device_id: u32::from(put_intro.device_id),
                ticket: put_intro.ticket.as_bytes().to_vec(),
                blob: put_intro.blob.clone(),
            }),
            Self::ReadIntro(read) => Body::ReadIntro(wire::ReadIntroRequest {
                account_id: read.account_id.to_vec(),
                device_id: u32::from(read.device_id),
                auth_proof: read.auth_proof.to_vec(),
                challenge_nonce: read.challenge_nonce.as_bytes().to_vec(),
            }),
            Self::PublishLinkingBundle(bundle) => {
                Body::PublishLinkingBundle(wire::PublishLinkingBundleRequest {
                    bundle: bundle.as_bytes().to_vec(),
                })
            }
            Self::FetchLinkingBundle(fetch) => {
                Body::FetchLinkingBundle(wire::FetchLinkingBundleRequest {
                    account_id: fetch.account_id.to_vec(),
                })
            }
            Self::CloseLinking(close) => Body::CloseLinking(wire::CloseLinkingRequest {
                account_id: close.account_id.to_vec(),
                auth_proof: close.auth_proof.to_vec(),
                challenge_nonce: close.challenge_nonce.as_bytes().to_vec(),
            }),
            Self::ConfirmLinkingIntro(confirm) => {
                Body::ConfirmLinkingIntro(wire::ConfirmLinkingIntroRequest {
                    account_id: confirm.account_id.to_vec(),
                    names: confirm
                        .names
                        .as_slice()
                        .iter()
                        .map(|name| name.as_bytes().to_vec())
                        .collect(),
                    auth_proof: confirm.auth_proof.to_vec(),
                    challenge_nonce: confirm.challenge_nonce.as_bytes().to_vec(),
                })
            }
        }
    }

    /// Decodes untrusted bytes: the overall cap, then the cap of the variant
    /// the first byte names, then protobuf and fields, then the per-variant
    /// cap of the body kept, then the canonical re-encode check.
    ///
    /// # Errors
    /// The first violated limit or rule. Before protobuf runs, a first byte
    /// that is not the tag of a body field is refused as
    /// [`MailboxV1Error::NotCanonical`] when it is a one-byte tag of another
    /// field and as [`MailboxV1Error::Malformed`] otherwise, and the body
    /// must be the one field of the envelope: bytes after it are
    /// [`MailboxV1Error::NotCanonical`], a body cut short is
    /// [`MailboxV1Error::Malformed`].
    pub fn decode(bytes: &[u8]) -> Result<Self, MailboxV1Error> {
        check_len(bytes, MAX_REQUEST_BYTES)?;
        let max = match bytes.first() {
            // An empty envelope has no body; the parse refuses it as such.
            None => MAX_REQUEST_BYTES,
            Some(&first) => body_cap_by_first_byte(first).ok_or(first_byte_error(first))?,
        };
        check_len(bytes, max)?;
        if !bytes.is_empty() {
            check_one_body_field(bytes)?;
        }
        decode_canonical(bytes, max, Self::parse, Self::encode)
    }

    fn parse(bytes: &[u8]) -> Result<Self, MailboxV1Error> {
        let envelope =
            wire::MailboxRequest::decode(bytes).map_err(|_| MailboxV1Error::Malformed)?;
        let body = envelope.body.ok_or(MailboxV1Error::MissingBody)?;
        let request = Self::from_wire_body(body)?;
        check_len(bytes, request.max_encoded_bytes())?;
        request.validate()?;
        Ok(request)
    }

    fn from_wire_body(body: wire::mailbox_request::Body) -> Result<Self, MailboxV1Error> {
        use wire::mailbox_request::Body;
        Ok(match body {
            Body::Put(put) => Self::Put(Put {
                mailbox_id: mailbox_id(&put.mailbox_id)?,
                blob: put.blob,
                replica: put.replica,
                proof: WriteProof {
                    timestamp_ms: put.timestamp_ms,
                    signature: exact(&put.signature, MailboxField::Signature)?,
                },
            }),
            Body::Get(get) => Self::Get(Get {
                mailbox_id: mailbox_id(&get.mailbox_id)?,
                auth_proof: exact(&get.auth_proof, MailboxField::Signature)?,
                challenge_nonce: nonce(&get.challenge_nonce)?,
            }),
            Body::Challenge(challenge) => Self::Challenge(challenge_request(&challenge)?),
            Body::Register(register) => {
                let record = register
                    .record
                    .ok_or(MailboxV1Error::Missing(MailboxField::Record))?;
                Self::Register(RegistrationRecord::from_wire(&record)?)
            }
            Body::ReserveIntro(reserve) => Self::ReserveIntro(ReserveIntro {
                account_id: exact(&reserve.account_id, MailboxField::AccountId)?,
                device_id: device_id_from_wire(reserve.device_id)?,
            }),
            Body::PutIntro(put_intro) => Self::PutIntro(PutIntro {
                account_id: exact(&put_intro.account_id, MailboxField::AccountId)?,
                device_id: device_id_from_wire(put_intro.device_id)?,
                ticket: IntroTicket::from_wire(&put_intro.ticket)?,
                blob: put_intro.blob,
            }),
            Body::ReadIntro(read) => Self::ReadIntro(ReadIntro {
                account_id: exact(&read.account_id, MailboxField::AccountId)?,
                device_id: device_id_from_wire(read.device_id)?,
                auth_proof: exact(&read.auth_proof, MailboxField::Signature)?,
                challenge_nonce: nonce(&read.challenge_nonce)?,
            }),
            Body::PublishLinkingBundle(publish) => {
                Self::PublishLinkingBundle(LinkingBundleBytes::from_wire(&publish.bundle)?)
            }
            Body::FetchLinkingBundle(fetch) => Self::FetchLinkingBundle(FetchLinkingBundle {
                account_id: exact(&fetch.account_id, MailboxField::AccountId)?,
            }),
            Body::CloseLinking(close) => Self::CloseLinking(CloseLinking {
                account_id: exact(&close.account_id, MailboxField::AccountId)?,
                auth_proof: exact(&close.auth_proof, MailboxField::Signature)?,
                challenge_nonce: nonce(&close.challenge_nonce)?,
            }),
            Body::ConfirmLinkingIntro(confirm) => Self::ConfirmLinkingIntro(ConfirmLinkingIntro {
                account_id: exact(&confirm.account_id, MailboxField::AccountId)?,
                names: IntroBlobNames::from_wire(&confirm.names)?,
                auth_proof: exact(&confirm.auth_proof, MailboxField::Signature)?,
                challenge_nonce: nonce(&confirm.challenge_nonce)?,
            }),
        })
    }
}

/// The size cap of the request whose envelope starts with `first_byte`, or
/// `None` when that byte is not the tag of a body field.
///
/// The envelope has one field, the body (fields 1 to 11, all length-delimited,
/// wire type 2), and the encoder writes nothing else, so the canonical bytes
/// of every request start with the tag of its body, one byte. That byte names
/// the variant, so its cap (ADR 0021 §2.3; ADR 0025 §2.6.1 step 1: 1 905 bytes
/// for a publish; §2.5 and §2.8.3: 2 992 bytes for a confirm) is applied while
/// the request is read, before protobuf allocates for any field. Any other
/// first byte (a leading unknown field, a tag of another wire type) is refused
/// before protobuf runs (SL-PS827 item 1, [`first_byte_error`]): protobuf
/// would skip a leading
/// unknown field and then parse a body under the overall cap, for a confirm
/// up to about 131 000 empty names, before the field checks refuse it.
pub(super) const fn body_cap_by_first_byte(first_byte: u8) -> Option<usize> {
    const fn tag(field: u8) -> u8 {
        (field << 3) | 2
    }
    const PUT: u8 = tag(1);
    const GET: u8 = tag(2);
    const CHALLENGE: u8 = tag(3);
    const REGISTER: u8 = tag(4);
    const RESERVE_INTRO: u8 = tag(5);
    const PUT_INTRO: u8 = tag(6);
    const READ_INTRO: u8 = tag(7);
    const PUBLISH: u8 = tag(8);
    const FETCH: u8 = tag(9);
    const CLOSE: u8 = tag(10);
    const CONFIRM: u8 = tag(11);
    match first_byte {
        PUT => Some(MAX_PUT_REQUEST_BYTES),
        GET => Some(MAX_GET_REQUEST_BYTES),
        CHALLENGE => Some(MAX_CHALLENGE_REQUEST_BYTES),
        REGISTER => Some(MAX_REGISTER_REQUEST_BYTES),
        RESERVE_INTRO => Some(MAX_RESERVE_INTRO_REQUEST_BYTES),
        PUT_INTRO => Some(MAX_PUT_INTRO_REQUEST_BYTES),
        READ_INTRO => Some(MAX_READ_INTRO_REQUEST_BYTES),
        PUBLISH => Some(MAX_PUBLISH_LINKING_BUNDLE_REQUEST_BYTES),
        FETCH => Some(MAX_FETCH_LINKING_BUNDLE_REQUEST_BYTES),
        CLOSE => Some(MAX_CLOSE_LINKING_REQUEST_BYTES),
        CONFIRM => Some(MAX_CONFIRM_LINKING_INTRO_REQUEST_BYTES),
        _ => None,
    }
}

/// Why a first byte that is not the tag of a body field is refused, without
/// protobuf reading anything: a complete one-byte tag of another field (field
/// number 1 to 15, wire type 0, 1, 2 or 5) starts a protobuf message the
/// encoder never writes, a field before the body
/// ([`MailboxV1Error::NotCanonical`]); any other byte starts no protobuf
/// message of this protocol ([`MailboxV1Error::Malformed`]).
pub(super) const fn first_byte_error(first_byte: u8) -> MailboxV1Error {
    let field_number = first_byte >> 3;
    let wire_type = first_byte & 0x07;
    let one_byte_tag = first_byte < 0x80 && field_number != 0;
    if one_byte_tag && matches!(wire_type, 0 | 1 | 2 | 5) {
        MailboxV1Error::NotCanonical
    } else {
        MailboxV1Error::Malformed
    }
}

/// Checks, before protobuf runs, that the body whose tag is `bytes[0]` is the
/// only field of the envelope: its length varint is minimal and the body ends
/// exactly at the end of the bytes (SL-PS827 approval item 1).
///
/// Why: a protobuf `oneof` keeps the last body it reads. A put tag with a
/// short body followed by a confirm body of about 130 000 empty names passes
/// the cap of a put, and protobuf would allocate every name of the trailing
/// confirm before the field checks refuse it. The canonical envelope has one
/// field, so nothing it accepts is refused here.
///
/// # Errors
/// [`MailboxV1Error::Malformed`] for a length varint that does not end or a
/// body longer than the bytes; [`MailboxV1Error::NotCanonical`] for an
/// overlong varint or bytes after the body.
pub(super) fn check_one_body_field(bytes: &[u8]) -> Result<(), MailboxV1Error> {
    let after_tag = bytes.get(1..).unwrap_or_default();
    let (body_len, varint_len) = read_length_varint(after_tag)?;
    let declared_end = 1_usize
        .checked_add(varint_len)
        .and_then(|header| header.checked_add(body_len))
        .ok_or(MailboxV1Error::Malformed)?;
    match declared_end.cmp(&bytes.len()) {
        std::cmp::Ordering::Equal => Ok(()),
        std::cmp::Ordering::Greater => Err(MailboxV1Error::Malformed),
        std::cmp::Ordering::Less => Err(MailboxV1Error::NotCanonical),
    }
}

/// The value and the encoded length of the length varint at the start of
/// `bytes`. A varint has at most 10 bytes; one whose last byte is zero after a
/// first byte has a shorter encoding and is not canonical.
fn read_length_varint(bytes: &[u8]) -> Result<(usize, usize), MailboxV1Error> {
    const MAX_VARINT_BYTES: usize = 10;
    let mut value: u64 = 0;
    for (index, byte) in bytes.iter().take(MAX_VARINT_BYTES).enumerate() {
        let payload = u64::from(byte & 0x7F);
        // The tenth byte holds bit 63 only; more would not fit 64 bits.
        if index == MAX_VARINT_BYTES - 1 && payload > 1 {
            return Err(MailboxV1Error::Malformed);
        }
        let shift = 7 * u32::try_from(index).map_err(|_| MailboxV1Error::Malformed)?;
        value |= payload << shift;
        if byte & 0x80 == 0 {
            if index > 0 && *byte == 0 {
                return Err(MailboxV1Error::NotCanonical);
            }
            let value = usize::try_from(value).map_err(|_| MailboxV1Error::Malformed)?;
            return Ok((value, index + 1));
        }
    }
    Err(MailboxV1Error::Malformed)
}

/// A requestable purpose and its subject. Any other purpose is refused here,
/// so no later code can forget to (ADR 0021 §2.4).
fn challenge_request(message: &wire::ChallengeRequest) -> Result<ChallengeRequest, MailboxV1Error> {
    match ChallengePurpose::from_wire(message.purpose)? {
        ChallengePurpose::LinkingClose => Ok(ChallengeRequest::LinkingClose(
            IntroQueueKey::from_wire(&message.subject)?,
        )),
        ChallengePurpose::MailboxRead => Ok(ChallengeRequest::MailboxRead(mailbox_id_subject(
            &message.subject,
        )?)),
        ChallengePurpose::IntroRead => Ok(ChallengeRequest::IntroRead(IntroQueueKey::from_wire(
            &message.subject,
        )?)),
        ChallengePurpose::IntroTicket => Err(MailboxV1Error::TicketPurposeNotRequestable),
    }
}

fn mailbox_id_subject(bytes: &[u8]) -> Result<MailboxId, MailboxV1Error> {
    exact(bytes, MailboxField::Subject).map(MailboxId::new)
}
