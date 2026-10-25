// SPDX-License-Identifier: AGPL-3.0-only
//! Why a `/pigeon/mailbox/1` message was refused by the structural checks.
//! Never carries message content (no key, id, nonce, ticket or signature byte).

use std::fmt;

/// The field a [`MailboxV1Error`] is about.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MailboxField {
    /// `mailbox_id`.
    MailboxId,
    /// `mailbox_public_key` of a registration record.
    MailboxPublicKey,
    /// `write_public_key` of a registration record.
    WritePublicKey,
    /// A `signature` or `auth_proof`.
    Signature,
    /// `challenge_nonce` or the `nonce` of a challenge response.
    ChallengeNonce,
    /// `subject` of a challenge request.
    Subject,
    /// `account_id`.
    AccountId,
    /// `ticket`.
    Ticket,
    /// The `record` of a register request.
    Record,
    /// `bundle` of a linking request or response.
    Bundle,
}

impl fmt::Display for MailboxField {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let name = match self {
            Self::MailboxId => "mailbox_id",
            Self::MailboxPublicKey => "mailbox_public_key",
            Self::WritePublicKey => "write_public_key",
            Self::Signature => "signature",
            Self::ChallengeNonce => "challenge_nonce",
            Self::Subject => "subject",
            Self::AccountId => "account_id",
            Self::Ticket => "ticket",
            Self::Record => "record",
            Self::Bundle => "bundle",
        };
        formatter.write_str(name)
    }
}

/// Why a mailbox v1 message was refused before any cryptography.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum MailboxV1Error {
    /// The encoded message is larger than its cap; nothing was decoded.
    #[error("encoded message of {len} bytes exceeds the limit of {max} bytes")]
    TooLarge {
        /// Observed encoded length.
        len: usize,
        /// Applicable limit.
        max: usize,
    },
    /// The bytes are not a protobuf encoding of the message.
    #[error("malformed protobuf message")]
    Malformed,
    /// The bytes decode, but are not the one canonical encoding of the values
    /// (unknown field, default value written out, repeated or reordered
    /// field, non-minimal varint, a second body).
    #[error("message bytes are not in canonical form")]
    NotCanonical,
    /// The envelope has no body.
    #[error("envelope without body")]
    MissingBody,
    /// A required sub-message is absent.
    #[error("field {0} is missing")]
    Missing(MailboxField),
    /// A field has a length other than its exact one.
    #[error("field {field} has an invalid length of {len} bytes")]
    FieldLength {
        /// The field.
        field: MailboxField,
        /// Observed length.
        len: usize,
    },
    /// A public key whose type byte is not Curve25519 (`0x05`).
    #[error("field {0} does not start with the Curve25519 type byte")]
    InvalidKeyType(MailboxField),
    /// A device id outside `1..=127`, refused as received, before any
    /// narrowing (ADR 0014 §2.5 step 2; ADR 0021 §2.7).
    #[error("device id {0} is outside 1..=127")]
    InvalidDeviceId(u32),
    /// A blob is empty.
    #[error("empty blob")]
    EmptyBlob,
    /// A blob is larger than the limit.
    #[error("blob of {0} bytes exceeds the limit")]
    BlobTooLarge(usize),
    /// More blobs in a response than the limit.
    #[error("{0} blobs exceed the limit")]
    TooManyBlobs(usize),
    /// The blobs of a response add up to more than the limit.
    #[error("blobs of {0} bytes exceed the response limit")]
    ResponseBlobsTooLarge(usize),
    /// The error code is unknown or unspecified.
    #[error("unknown error code {0}")]
    UnknownErrorCode(i32),
    /// The challenge purpose is unknown or unspecified.
    #[error("unknown challenge purpose {0}")]
    UnknownPurpose(i32),
    /// A challenge request names the intro ticket purpose, which only
    /// `ReserveIntro` issues (ADR 0021 §2.4).
    #[error("the intro ticket purpose cannot be requested")]
    TicketPurposeNotRequestable,
}
