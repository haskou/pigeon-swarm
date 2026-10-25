// SPDX-License-Identifier: AGPL-3.0-only
//! The validated application types of the mailbox protocol and their `Debug`
//! forms, which never show blob, proof or signature bytes.
//!
//! The limits are checked in [`super::validation`]; the protobuf mapping is in
//! [`super::codec`].

use std::fmt;

use super::wire::ErrorCode;
use crate::{
    challenge::{ChallengeNonce, ChallengeRequest},
    limits::MAILBOX_PUBLIC_KEY_BYTES,
    mailbox_id::MailboxId,
};

/// Store one blob.
///
/// `Debug` shows the truncated mailbox id and the blob length, never its bytes.
#[derive(Clone, PartialEq, Eq)]
pub struct Put {
    /// Target mailbox.
    pub mailbox_id: MailboxId,
    /// Opaque ciphertext, `1..=MAX_BLOB_BYTES` bytes.
    pub blob: Vec<u8>,
    /// The sender is replicating a blob it already accepted; do not forward.
    pub replica: bool,
}

impl fmt::Debug for Put {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Put")
            .field("mailbox_id", &self.mailbox_id)
            .field("blob_len", &self.blob.len())
            .field("replica", &self.replica)
            .finish()
    }
}

/// Read a mailbox.
///
/// `Debug` shows the truncated mailbox id, the truncated nonce and the proof
/// length, never the proof bytes.
#[derive(Clone, PartialEq, Eq)]
pub struct Get {
    /// Source mailbox.
    pub mailbox_id: MailboxId,
    /// Proof of the right to read, at most [`MAX_AUTH_PROOF_BYTES`]: the
    /// signature of the retired `Get` proof of `/0`, which every node denies (PS-501
    /// removed its message builder).
    ///
    /// [`MAX_AUTH_PROOF_BYTES`]: crate::mailbox::MAX_AUTH_PROOF_BYTES
    pub auth_proof: Vec<u8>,
    /// The nonce the node issued and `auth_proof` signs.
    pub challenge_nonce: ChallengeNonce,
}

impl fmt::Debug for Get {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Get")
            .field("mailbox_id", &self.mailbox_id)
            .field("auth_proof_len", &self.auth_proof.len())
            .field("challenge_nonce", &self.challenge_nonce)
            .finish()
    }
}

/// Register a new mailbox with its read key.
///
/// `Debug` shows the truncated mailbox id and nonce and the proof length,
/// never the proof bytes.
#[derive(Clone, PartialEq, Eq)]
pub struct Register {
    /// The mailbox to register.
    pub mailbox_id: MailboxId,
    /// The mailbox public key in its 33-byte serialization. Only the length is
    /// checked here (`pigeon-proto` has no crypto); the node accepts nothing
    /// that is not a canonical device authentication key.
    pub public_key: [u8; MAILBOX_PUBLIC_KEY_BYTES],
    /// Proof of possession, at most [`MAX_AUTH_PROOF_BYTES`]: the signature by
    /// the matching private key over the retired `Register` proof of `/0`, which every
    /// node denies (PS-501 removed its message builder).
    ///
    /// [`MAX_AUTH_PROOF_BYTES`]: crate::mailbox::MAX_AUTH_PROOF_BYTES
    pub proof: Vec<u8>,
    /// The nonce the node issued and `proof` signs.
    pub challenge_nonce: ChallengeNonce,
}

impl fmt::Debug for Register {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Register")
            .field("mailbox_id", &self.mailbox_id)
            .field("proof_len", &self.proof.len())
            .field("challenge_nonce", &self.challenge_nonce)
            .finish_non_exhaustive()
    }
}

/// A validated request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Request {
    /// `PutRequest`.
    Put(Put),
    /// `GetRequest`.
    Get(Get),
    /// `ChallengeRequest`.
    Challenge(ChallengeRequest),
    /// `RegisterRequest`.
    Register(Register),
}

/// A validated response.
///
/// `Debug` shows only the number and total size of the blobs, never their bytes.
#[derive(Clone, PartialEq, Eq)]
pub enum Response {
    /// `PutResponse`: the blob is stored.
    Put,
    /// `GetResponse`: the blobs, oldest first.
    Get {
        /// The mailbox contents returned.
        blobs: Vec<Vec<u8>>,
    },
    /// `RegisterResponse`: the mailbox is registered with the requested key.
    Register,
    /// `ChallengeResponse`: a one-time nonce to sign.
    Challenge {
        /// The nonce the node issued.
        nonce: ChallengeNonce,
    },
    /// `ErrorResponse`.
    Error(ErrorCode),
}

impl fmt::Debug for Response {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Put => f.write_str("Put"),
            Self::Register => f.write_str("Register"),
            Self::Get { blobs } => f
                .debug_struct("Get")
                .field("blobs", &blobs.len())
                .field("blob_bytes", &blobs.iter().map(Vec::len).sum::<usize>())
                .finish(),
            Self::Challenge { nonce } => f.debug_struct("Challenge").field("nonce", nonce).finish(),
            Self::Error(code) => f.debug_tuple("Error").field(code).finish(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::limits::{CHALLENGE_NONCE_BYTES, MAILBOX_ID_BYTES};

    #[test]
    fn put_debug_shows_lengths_not_blob_bytes() {
        let put = Put {
            mailbox_id: MailboxId::new([0xAB; MAILBOX_ID_BYTES]),
            blob: b"TOPSECRETBLOB".to_vec(),
            replica: true,
        };
        let expected = "Put { mailbox_id: MailboxId(abababab..), blob_len: 13, replica: true }";
        assert_eq!(format!("{put:?}"), expected);
        let request = format!("{:?}", Request::Put(put));
        assert!(request.contains("blob_len: 13"), "{request}");
        assert!(!request.contains("TOPSECRET"), "{request}");
        assert!(!request.contains("84, 79"), "{request}");
    }

    #[test]
    fn get_debug_shows_lengths_not_proof_bytes() {
        let get = Get {
            mailbox_id: MailboxId::new([0xCD; MAILBOX_ID_BYTES]),
            auth_proof: b"TOPSECRETPROOF".to_vec(),
            challenge_nonce: ChallengeNonce::new([0xEF; CHALLENGE_NONCE_BYTES]),
        };
        let expected = "Get { mailbox_id: MailboxId(cdcdcdcd..), auth_proof_len: 14, \
                        challenge_nonce: ChallengeNonce(efefefef..) }";
        assert_eq!(format!("{get:?}"), expected);
        let request = format!("{:?}", Request::Get(get));
        assert!(!request.contains("TOPSECRET"), "{request}");
        assert!(!request.contains("84, 79"), "{request}");
    }

    #[test]
    fn register_debug_shows_lengths_not_proof_or_key_bytes() {
        let register = Register {
            mailbox_id: MailboxId::new([0xCD; MAILBOX_ID_BYTES]),
            public_key: [0x55; MAILBOX_PUBLIC_KEY_BYTES],
            proof: b"TOPSECRETPROOF".to_vec(),
            challenge_nonce: ChallengeNonce::new([0xEF; CHALLENGE_NONCE_BYTES]),
        };
        let expected = "Register { mailbox_id: MailboxId(cdcdcdcd..), proof_len: 14, \
                        challenge_nonce: ChallengeNonce(efefefef..), .. }";
        assert_eq!(format!("{register:?}"), expected);
        let request = format!("{:?}", Request::Register(register));
        assert!(!request.contains("TOPSECRET"), "{request}");
        assert!(!request.contains("84, 79"), "{request}");
        assert!(!request.contains("85, 85"), "{request}");
    }

    #[test]
    fn response_debug_shows_counts_not_blob_bytes() {
        let response = Response::Get {
            blobs: vec![b"TOPSECRETONE".to_vec(), b"TOPSECRET2".to_vec()],
        };
        assert_eq!(format!("{response:?}"), "Get { blobs: 2, blob_bytes: 22 }");
        assert_eq!(format!("{:?}", Response::Put), "Put");
        assert_eq!(format!("{:?}", Response::Register), "Register");
        assert_eq!(
            format!("{:?}", Response::Error(ErrorCode::Denied)),
            "Error(Denied)"
        );
    }

    #[test]
    fn challenge_response_debug_shows_the_truncated_nonce() {
        let response = Response::Challenge {
            nonce: ChallengeNonce::new([0xAB; CHALLENGE_NONCE_BYTES]),
        };
        assert_eq!(
            format!("{response:?}"),
            "Challenge { nonce: ChallengeNonce(abababab..) }"
        );
    }
}
