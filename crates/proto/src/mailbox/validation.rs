// SPDX-License-Identifier: AGPL-3.0-only
//! Field and size limits of the mailbox messages (spec §4.5).
//!
//! [`super::codec`] calls these checks on both sides: before encoding, so a
//! well-behaved sender never produces a message its peer rejects, and while
//! decoding, so an invalid value never reaches the node logic.

use super::{
    messages::{Request, Response},
    wire::ErrorCode,
};
use crate::{
    error::ProtoError,
    limits::{
        MAX_AUTH_PROOF_BYTES, MAX_BLOB_BYTES, MAX_CHALLENGE_REQUEST_BYTES, MAX_GET_BLOBS,
        MAX_GET_REQUEST_BYTES, MAX_GET_RESPONSE_BLOB_BYTES, MAX_REGISTER_REQUEST_BYTES,
        MAX_REQUEST_BYTES,
    },
};

/// Rejects an encoded message longer than `max`, before anything parses it.
pub(super) fn check_len(bytes: &[u8], max: usize) -> Result<(), ProtoError> {
    if bytes.len() > max {
        return Err(ProtoError::TooLarge {
            len: bytes.len(),
            max,
        });
    }
    Ok(())
}

fn check_blob(blob: &[u8]) -> Result<(), ProtoError> {
    if blob.is_empty() {
        return Err(ProtoError::EmptyBlob);
    }
    if blob.len() > MAX_BLOB_BYTES {
        return Err(ProtoError::BlobTooLarge(blob.len()));
    }
    Ok(())
}

fn check_proof(proof: &[u8]) -> Result<(), ProtoError> {
    if proof.len() > MAX_AUTH_PROOF_BYTES {
        return Err(ProtoError::AuthProofTooLarge(proof.len()));
    }
    Ok(())
}

fn check_blobs(blobs: &[Vec<u8>]) -> Result<(), ProtoError> {
    if blobs.len() > MAX_GET_BLOBS {
        return Err(ProtoError::TooManyBlobs(blobs.len()));
    }
    let mut total = 0_usize;
    for blob in blobs {
        check_blob(blob)?;
        total += blob.len();
    }
    if total > MAX_GET_RESPONSE_BLOB_BYTES {
        return Err(ProtoError::ResponseBlobsTooLarge(total));
    }
    Ok(())
}

impl Request {
    /// Checks the field limits.
    ///
    /// # Errors
    /// The first violated limit.
    pub fn validate(&self) -> Result<(), ProtoError> {
        match self {
            Self::Put(put) => check_blob(&put.blob),
            Self::Get(get) => check_proof(&get.auth_proof),
            Self::Register(register) => check_proof(&register.proof),
            Self::Challenge(_) => Ok(()),
        }
    }

    /// The largest encoding this variant can have. Decoding checks it after
    /// parsing, because the overall request cap only bounds the biggest
    /// variant (a blob) and protobuf skips unknown fields silently.
    pub(super) const fn max_encoded_bytes(&self) -> usize {
        match self {
            Self::Put(_) => MAX_REQUEST_BYTES,
            Self::Get(_) => MAX_GET_REQUEST_BYTES,
            Self::Challenge(_) => MAX_CHALLENGE_REQUEST_BYTES,
            Self::Register(_) => MAX_REGISTER_REQUEST_BYTES,
        }
    }
}

impl Response {
    /// Checks the field limits.
    ///
    /// # Errors
    /// The first violated limit.
    pub fn validate(&self) -> Result<(), ProtoError> {
        match self {
            Self::Put | Self::Register | Self::Challenge { .. } => Ok(()),
            Self::Get { blobs } => check_blobs(blobs),
            Self::Error(code) => match code {
                ErrorCode::Unspecified => Err(ProtoError::UnknownErrorCode(*code as i32)),
                _ => Ok(()),
            },
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        limits::{MAILBOX_ID_BYTES, MAX_RESPONSE_BYTES},
        mailbox::Put,
        mailbox_id::MailboxId,
    };

    fn id() -> MailboxId {
        MailboxId::new([7; MAILBOX_ID_BYTES])
    }

    #[test]
    fn blob_over_the_maximum_is_rejected_on_encode() {
        let request = Request::Put(Put {
            mailbox_id: id(),
            blob: vec![0; MAX_BLOB_BYTES + 1],
            replica: false,
        });
        assert_eq!(
            request.encode(),
            Err(ProtoError::BlobTooLarge(MAX_BLOB_BYTES + 1))
        );
    }

    #[test]
    fn empty_blob_is_rejected() {
        let request = Request::Put(Put {
            mailbox_id: id(),
            blob: vec![],
            replica: false,
        });
        assert_eq!(request.encode(), Err(ProtoError::EmptyBlob));
    }

    #[test]
    fn response_blob_count_and_total_are_limited() {
        let many = vec![vec![1_u8]; MAX_GET_BLOBS + 1];
        assert_eq!(
            Response::Get { blobs: many }.encode(),
            Err(ProtoError::TooManyBlobs(MAX_GET_BLOBS + 1))
        );
        let big = vec![vec![1_u8; MAX_BLOB_BYTES]; 5];
        assert_eq!(
            Response::Get { blobs: big }.encode(),
            Err(ProtoError::ResponseBlobsTooLarge(5 * MAX_BLOB_BYTES))
        );
        // Four maximum blobs fit exactly and the encoding is within the bound.
        let four = Response::Get {
            blobs: vec![vec![1_u8; MAX_BLOB_BYTES]; 4],
        };
        let bytes = four.encode().unwrap();
        assert!(bytes.len() <= MAX_RESPONSE_BYTES);
        assert_eq!(Response::decode(&bytes).unwrap(), four);
    }
}
