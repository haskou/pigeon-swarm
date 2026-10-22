// SPDX-License-Identifier: AGPL-3.0-only
//! The one error type of this crate: why a message from the wire was rejected.
//!
//! Its own module so that [`crate::challenge`] and [`crate::mailbox`] can both
//! use it without importing each other. The public path is
//! [`crate::mailbox::ProtoError`].

use crate::limits::{
    CHALLENGE_NONCE_BYTES, MAILBOX_ID_BYTES, MAILBOX_PUBLIC_KEY_BYTES, MAX_AUTH_PROOF_BYTES,
    MAX_BLOB_BYTES, MAX_GET_BLOBS, MAX_GET_RESPONSE_BLOB_BYTES, MAX_NODE_PEER_ID_BYTES,
};

/// Why a message was rejected. Never carries message content.
#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum ProtoError {
    /// The encoded message is larger than the protocol allows.
    #[error("encoded message of {len} bytes exceeds the limit of {max} bytes")]
    TooLarge {
        /// Observed encoded length.
        len: usize,
        /// Applicable limit.
        max: usize,
    },
    /// The bytes are not a valid protobuf message.
    #[error("malformed protobuf: {0}")]
    Malformed(String),
    /// The envelope has no body.
    #[error("envelope without body")]
    MissingBody,
    /// `mailbox_id` is not exactly 32 bytes.
    #[error("mailbox id must be {MAILBOX_ID_BYTES} bytes, got {0}")]
    InvalidMailboxId(usize),
    /// `public_key` is not exactly 33 bytes.
    #[error("mailbox public key must be {MAILBOX_PUBLIC_KEY_BYTES} bytes, got {0}")]
    InvalidMailboxPublicKey(usize),
    /// A blob is empty.
    #[error("empty blob")]
    EmptyBlob,
    /// A blob is larger than [`MAX_BLOB_BYTES`].
    #[error("blob of {0} bytes exceeds the limit of {MAX_BLOB_BYTES} bytes")]
    BlobTooLarge(usize),
    /// A challenge nonce is not exactly 32 bytes.
    #[error("challenge nonce must be {CHALLENGE_NONCE_BYTES} bytes, got {0}")]
    InvalidChallengeNonce(usize),
    /// The node peer id in a signed message is empty or longer than 255 bytes.
    #[error("node peer id must be 1 to {MAX_NODE_PEER_ID_BYTES} bytes, got {0}")]
    InvalidNodePeerId(usize),
    /// `auth_proof` is larger than [`MAX_AUTH_PROOF_BYTES`].
    #[error("auth proof of {0} bytes exceeds the limit of {MAX_AUTH_PROOF_BYTES} bytes")]
    AuthProofTooLarge(usize),
    /// More than [`MAX_GET_BLOBS`] blobs in a response.
    #[error("{0} blobs exceed the limit of {MAX_GET_BLOBS}")]
    TooManyBlobs(usize),
    /// The blobs of a response add up to more than [`MAX_GET_RESPONSE_BLOB_BYTES`].
    #[error("blobs of {0} bytes exceed the response limit of {MAX_GET_RESPONSE_BLOB_BYTES} bytes")]
    ResponseBlobsTooLarge(usize),
    /// The error code is unknown or unspecified.
    #[error("unknown error code {0}")]
    UnknownErrorCode(i32),
}
