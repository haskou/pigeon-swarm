// SPDX-License-Identifier: AGPL-3.0-only
//! Validation and protobuf mapping of the `/pigeon/mailbox/1` requests.
//!
//! Decoding checks, in this order: the overall size cap, the protobuf and
//! every field (exact lengths, device id as received, challenge purpose), the
//! per-variant size cap, then that the message re-encodes to exactly the
//! received bytes. Encoding validates first.

use prost::Message as _;

use super::{
    ChallengePurpose, ChallengeRequest, Get, IntroQueueKey, IntroTicket, MailboxField,
    MailboxV1Error, Put, PutIntro, ReadIntro, RegistrationRecord, Request, ReserveIntro,
    WriteProof, check_blob, check_len, decode_canonical, device_id_from_wire, exact,
    limits::{
        MAX_CHALLENGE_REQUEST_BYTES, MAX_GET_REQUEST_BYTES, MAX_PUT_INTRO_REQUEST_BYTES,
        MAX_PUT_REQUEST_BYTES, MAX_READ_INTRO_REQUEST_BYTES, MAX_REGISTER_REQUEST_BYTES,
        MAX_REQUEST_BYTES, MAX_RESERVE_INTRO_REQUEST_BYTES,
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
    /// Checks the content limits the types do not carry: the blob size.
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
            | Self::ReadIntro(_) => Ok(()),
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
        }
    }

    /// Decodes untrusted bytes: size first, then protobuf and fields, then the
    /// per-variant cap, then the canonical re-encode check.
    ///
    /// # Errors
    /// The first violated limit or rule.
    pub fn decode(bytes: &[u8]) -> Result<Self, MailboxV1Error> {
        decode_canonical(bytes, MAX_REQUEST_BYTES, Self::parse, Self::encode)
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
        })
    }
}

/// A requestable purpose and its subject. Any other purpose is refused here,
/// so no later code can forget to (ADR 0021 §2.4).
fn challenge_request(message: &wire::ChallengeRequest) -> Result<ChallengeRequest, MailboxV1Error> {
    match ChallengePurpose::from_wire(message.purpose)? {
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
