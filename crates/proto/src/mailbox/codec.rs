// SPDX-License-Identifier: AGPL-3.0-only
//! Protobuf encoding and decoding of the mailbox messages.
//!
//! Decoding checks the encoded size first, then the protobuf, then the
//! per-variant size cap and every field limit ([`super::validation`]).
//! Encoding validates first.

use prost::Message as _;

use super::{
    messages::{Get, Put, Register, Request, Response},
    validation::check_len,
    wire::{self, ErrorCode},
};
use crate::{
    challenge::{ChallengeNonce, ChallengeRequest},
    error::ProtoError,
    limits::{MAILBOX_PUBLIC_KEY_BYTES, MAX_REQUEST_BYTES, MAX_RESPONSE_BYTES},
    mailbox_id::MailboxId,
};

impl Request {
    /// Encodes after validating.
    ///
    /// # Errors
    /// The first violated limit.
    pub fn encode(&self) -> Result<Vec<u8>, ProtoError> {
        self.validate()?;
        let body = match self {
            Self::Put(put) => wire::mailbox_request::Body::Put(wire::PutRequest {
                mailbox_id: put.mailbox_id.as_bytes().to_vec(),
                blob: put.blob.clone(),
                replica: put.replica,
            }),
            Self::Get(get) => wire::mailbox_request::Body::Get(wire::GetRequest {
                mailbox_id: get.mailbox_id.as_bytes().to_vec(),
                auth_proof: get.auth_proof.clone(),
                challenge_nonce: get.challenge_nonce.as_bytes().to_vec(),
            }),
            Self::Challenge(challenge) => {
                wire::mailbox_request::Body::Challenge(wire::ChallengeRequest {
                    mailbox_id: challenge.mailbox_id.as_bytes().to_vec(),
                })
            }
            Self::Register(register) => {
                wire::mailbox_request::Body::Register(wire::RegisterRequest {
                    mailbox_id: register.mailbox_id.as_bytes().to_vec(),
                    public_key: register.public_key.to_vec(),
                    proof: register.proof.clone(),
                    challenge_nonce: register.challenge_nonce.as_bytes().to_vec(),
                })
            }
        };
        Ok(wire::MailboxRequest { body: Some(body) }.encode_to_vec())
    }

    /// Decodes untrusted bytes: size first, then protobuf, then field limits.
    ///
    /// # Errors
    /// The first violated limit or a protobuf error.
    pub fn decode(bytes: &[u8]) -> Result<Self, ProtoError> {
        check_len(bytes, MAX_REQUEST_BYTES)?;
        let envelope = wire::MailboxRequest::decode(bytes)
            .map_err(|err| ProtoError::Malformed(err.to_string()))?;
        let request = match envelope.body.ok_or(ProtoError::MissingBody)? {
            wire::mailbox_request::Body::Put(put) => Self::Put(Put {
                mailbox_id: MailboxId::from_slice(&put.mailbox_id)?,
                blob: put.blob,
                replica: put.replica,
            }),
            wire::mailbox_request::Body::Get(get) => Self::Get(Get {
                mailbox_id: MailboxId::from_slice(&get.mailbox_id)?,
                auth_proof: get.auth_proof,
                challenge_nonce: ChallengeNonce::from_slice(&get.challenge_nonce)?,
            }),
            wire::mailbox_request::Body::Challenge(challenge) => {
                Self::Challenge(ChallengeRequest {
                    mailbox_id: MailboxId::from_slice(&challenge.mailbox_id)?,
                })
            }
            wire::mailbox_request::Body::Register(register) => Self::Register(Register {
                mailbox_id: MailboxId::from_slice(&register.mailbox_id)?,
                public_key: <[u8; MAILBOX_PUBLIC_KEY_BYTES]>::try_from(
                    register.public_key.as_slice(),
                )
                .map_err(|_| ProtoError::InvalidMailboxPublicKey(register.public_key.len()))?,
                proof: register.proof,
                challenge_nonce: ChallengeNonce::from_slice(&register.challenge_nonce)?,
            }),
        };
        // The overall check above only bounds the biggest variant (a blob).
        check_len(bytes, request.max_encoded_bytes())?;
        request.validate()?;
        Ok(request)
    }
}

impl Response {
    /// Encodes after validating.
    ///
    /// # Errors
    /// The first violated limit.
    pub fn encode(&self) -> Result<Vec<u8>, ProtoError> {
        self.validate()?;
        let body = match self {
            Self::Put => wire::mailbox_response::Body::Put(wire::PutResponse {}),
            Self::Register => wire::mailbox_response::Body::Register(wire::RegisterResponse {}),
            Self::Get { blobs } => wire::mailbox_response::Body::Get(wire::GetResponse {
                blobs: blobs.clone(),
            }),
            Self::Challenge { nonce } => {
                wire::mailbox_response::Body::Challenge(wire::ChallengeResponse {
                    nonce: nonce.as_bytes().to_vec(),
                })
            }
            Self::Error(code) => {
                wire::mailbox_response::Body::Error(wire::ErrorResponse { code: *code as i32 })
            }
        };
        Ok(wire::MailboxResponse { body: Some(body) }.encode_to_vec())
    }

    /// Decodes untrusted bytes: size first, then protobuf, then field limits.
    ///
    /// # Errors
    /// The first violated limit or a protobuf error.
    pub fn decode(bytes: &[u8]) -> Result<Self, ProtoError> {
        check_len(bytes, MAX_RESPONSE_BYTES)?;
        let envelope = wire::MailboxResponse::decode(bytes)
            .map_err(|err| ProtoError::Malformed(err.to_string()))?;
        let response = match envelope.body.ok_or(ProtoError::MissingBody)? {
            wire::mailbox_response::Body::Put(_) => Self::Put,
            wire::mailbox_response::Body::Register(_) => Self::Register,
            wire::mailbox_response::Body::Get(get) => Self::Get { blobs: get.blobs },
            wire::mailbox_response::Body::Challenge(challenge) => Self::Challenge {
                nonce: ChallengeNonce::from_slice(&challenge.nonce)?,
            },
            wire::mailbox_response::Body::Error(error) => Self::Error(
                ErrorCode::try_from(error.code)
                    .map_err(|_| ProtoError::UnknownErrorCode(error.code))?,
            ),
        };
        response.validate()?;
        Ok(response)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::limits::{
        CHALLENGE_NONCE_BYTES, MAILBOX_ID_BYTES, MAX_AUTH_PROOF_BYTES, MAX_BLOB_BYTES,
        MAX_CHALLENGE_REQUEST_BYTES, MAX_GET_REQUEST_BYTES, MAX_REGISTER_REQUEST_BYTES,
    };

    fn id() -> MailboxId {
        MailboxId::new([7; MAILBOX_ID_BYTES])
    }

    fn nonce() -> ChallengeNonce {
        ChallengeNonce::new([8; CHALLENGE_NONCE_BYTES])
    }

    fn register() -> Register {
        Register {
            mailbox_id: id(),
            public_key: [5; MAILBOX_PUBLIC_KEY_BYTES],
            proof: vec![9; 64],
            challenge_nonce: nonce(),
        }
    }

    fn raw_register(
        mailbox_id: usize,
        public_key: usize,
        proof: usize,
        nonce: usize,
    ) -> wire::MailboxRequest {
        wire::MailboxRequest {
            body: Some(wire::mailbox_request::Body::Register(
                wire::RegisterRequest {
                    mailbox_id: vec![1; mailbox_id],
                    public_key: vec![5; public_key],
                    proof: vec![0; proof],
                    challenge_nonce: vec![2; nonce],
                },
            )),
        }
    }

    #[test]
    fn a_register_with_valid_fields_decodes_from_the_raw_message() {
        let raw = raw_register(32, 33, 64, 32);
        assert!(matches!(
            Request::decode(&raw.encode_to_vec()),
            Ok(Request::Register(_))
        ));
    }

    #[test]
    fn a_register_field_of_the_wrong_length_is_rejected() {
        for len in [0_usize, 1, 31, 33, 64] {
            assert_eq!(
                Request::decode(&raw_register(len, 33, 64, 32).encode_to_vec()),
                Err(ProtoError::InvalidMailboxId(len)),
                "mailbox id of {len}"
            );
        }
        for len in [0_usize, 1, 32, 34, 65] {
            assert_eq!(
                Request::decode(&raw_register(32, len, 64, 32).encode_to_vec()),
                Err(ProtoError::InvalidMailboxPublicKey(len)),
                "public key of {len}"
            );
        }
        for len in [0_usize, 1, 31, 33] {
            assert_eq!(
                Request::decode(&raw_register(32, 33, 64, len).encode_to_vec()),
                Err(ProtoError::InvalidChallengeNonce(len)),
                "nonce of {len}"
            );
        }
    }

    #[test]
    fn a_register_proof_over_the_maximum_is_rejected() {
        let raw = raw_register(32, 33, MAX_AUTH_PROOF_BYTES + 1, 32);
        assert_eq!(
            Request::decode(&raw.encode_to_vec()),
            Err(ProtoError::AuthProofTooLarge(MAX_AUTH_PROOF_BYTES + 1))
        );
    }

    #[test]
    fn the_largest_valid_register_fits_its_variant_cap() {
        let request = Request::Register(Register {
            proof: vec![0xFF; MAX_AUTH_PROOF_BYTES],
            ..register()
        });
        let bytes = request.encode().unwrap();
        assert!(bytes.len() <= MAX_REGISTER_REQUEST_BYTES, "{}", bytes.len());
        assert_eq!(Request::decode(&bytes).unwrap(), request);
    }

    #[test]
    fn a_register_padded_with_unknown_fields_is_rejected() {
        let valid = Request::Register(register()).encode().unwrap();
        let padded = with_unknown_field(valid, 100_000);
        assert_eq!(
            Request::decode(&padded),
            Err(ProtoError::TooLarge {
                len: padded.len(),
                max: MAX_REGISTER_REQUEST_BYTES
            })
        );
    }

    #[test]
    fn request_roundtrip() {
        for request in [
            Request::Put(Put {
                mailbox_id: id(),
                blob: vec![1, 2, 3],
                replica: true,
            }),
            Request::Get(Get {
                mailbox_id: id(),
                auth_proof: vec![9; 64],
                challenge_nonce: nonce(),
            }),
            Request::Challenge(ChallengeRequest { mailbox_id: id() }),
            Request::Register(register()),
        ] {
            let bytes = request.encode().unwrap();
            assert_eq!(Request::decode(&bytes).unwrap(), request);
        }
    }

    #[test]
    fn response_roundtrip() {
        for response in [
            Response::Put,
            Response::Register,
            Response::Get {
                blobs: vec![vec![1], vec![2, 3]],
            },
            Response::Get { blobs: vec![] },
            Response::Challenge { nonce: nonce() },
            Response::Error(ErrorCode::Denied),
            Response::Error(ErrorCode::KeyConflict),
            Response::Error(ErrorCode::RegistrationClosed),
            Response::Error(ErrorCode::QuotaExceeded),
        ] {
            let bytes = response.encode().unwrap();
            assert_eq!(Response::decode(&bytes).unwrap(), response);
        }
    }

    #[test]
    fn blob_of_exactly_the_maximum_is_accepted() {
        let request = Request::Put(Put {
            mailbox_id: id(),
            blob: vec![0xAB; MAX_BLOB_BYTES],
            replica: false,
        });
        let bytes = request.encode().unwrap();
        assert!(bytes.len() <= MAX_REQUEST_BYTES);
        assert_eq!(Request::decode(&bytes).unwrap(), request);
    }

    #[test]
    fn blob_over_the_maximum_is_rejected_on_decode() {
        // Built from the raw message so the sender-side check is bypassed.
        let wire = wire::MailboxRequest {
            body: Some(wire::mailbox_request::Body::Put(wire::PutRequest {
                mailbox_id: id().as_bytes().to_vec(),
                blob: vec![0; MAX_BLOB_BYTES + 1],
                replica: false,
            })),
        };
        assert_eq!(
            Request::decode(&wire.encode_to_vec()),
            Err(ProtoError::BlobTooLarge(MAX_BLOB_BYTES + 1))
        );
    }

    #[test]
    fn oversized_input_is_rejected_before_parsing() {
        let bytes = vec![0xFF; MAX_REQUEST_BYTES + 1];
        assert_eq!(
            Request::decode(&bytes),
            Err(ProtoError::TooLarge {
                len: MAX_REQUEST_BYTES + 1,
                max: MAX_REQUEST_BYTES
            })
        );
        let bytes = vec![0xFF; MAX_RESPONSE_BYTES + 1];
        assert!(matches!(
            Response::decode(&bytes),
            Err(ProtoError::TooLarge { .. })
        ));
    }

    #[test]
    fn mailbox_id_must_be_32_bytes() {
        for len in [0_usize, 1, 31, 33, 64] {
            let wire = wire::MailboxRequest {
                body: Some(wire::mailbox_request::Body::Get(wire::GetRequest {
                    mailbox_id: vec![1; len],
                    auth_proof: vec![],
                    challenge_nonce: vec![2; CHALLENGE_NONCE_BYTES],
                })),
            };
            assert_eq!(
                Request::decode(&wire.encode_to_vec()),
                Err(ProtoError::InvalidMailboxId(len))
            );
        }
    }

    #[test]
    fn auth_proof_over_the_maximum_is_rejected() {
        let wire = wire::MailboxRequest {
            body: Some(wire::mailbox_request::Body::Get(wire::GetRequest {
                mailbox_id: id().as_bytes().to_vec(),
                auth_proof: vec![0; MAX_AUTH_PROOF_BYTES + 1],
                challenge_nonce: vec![2; CHALLENGE_NONCE_BYTES],
            })),
        };
        assert_eq!(
            Request::decode(&wire.encode_to_vec()),
            Err(ProtoError::AuthProofTooLarge(MAX_AUTH_PROOF_BYTES + 1))
        );
    }

    #[test]
    fn envelope_without_body_is_rejected() {
        assert_eq!(Request::decode(&[]), Err(ProtoError::MissingBody));
        assert_eq!(Response::decode(&[]), Err(ProtoError::MissingBody));
    }

    #[test]
    fn garbage_is_malformed() {
        // Field 1, wire type 2 (length-delimited), claims 100 bytes, has 1.
        assert!(matches!(
            Request::decode(&[0x0A, 100, 1]),
            Err(ProtoError::Malformed(_))
        ));
    }

    #[test]
    fn unspecified_or_unknown_error_code_is_rejected() {
        let unspecified = wire::MailboxResponse {
            body: Some(wire::mailbox_response::Body::Error(wire::ErrorResponse {
                code: 0,
            })),
        };
        assert_eq!(
            Response::decode(&unspecified.encode_to_vec()),
            Err(ProtoError::UnknownErrorCode(0))
        );
        let unknown = wire::MailboxResponse {
            body: Some(wire::mailbox_response::Body::Error(wire::ErrorResponse {
                code: 99,
            })),
        };
        assert_eq!(
            Response::decode(&unknown.encode_to_vec()),
            Err(ProtoError::UnknownErrorCode(99))
        );
    }

    #[test]
    fn challenge_nonce_in_a_get_must_be_exactly_32_bytes() {
        for len in [0_usize, 1, 31, 33] {
            let wire = wire::MailboxRequest {
                body: Some(wire::mailbox_request::Body::Get(wire::GetRequest {
                    mailbox_id: id().as_bytes().to_vec(),
                    auth_proof: vec![0; 64],
                    challenge_nonce: vec![2; len],
                })),
            };
            assert_eq!(
                Request::decode(&wire.encode_to_vec()),
                Err(ProtoError::InvalidChallengeNonce(len))
            );
        }
    }

    #[test]
    fn challenge_request_needs_a_32_byte_mailbox_id() {
        let wire = wire::MailboxRequest {
            body: Some(wire::mailbox_request::Body::Challenge(
                wire::ChallengeRequest {
                    mailbox_id: vec![1; 31],
                },
            )),
        };
        assert_eq!(
            Request::decode(&wire.encode_to_vec()),
            Err(ProtoError::InvalidMailboxId(31))
        );
    }

    #[test]
    fn challenge_response_nonce_must_be_exactly_32_bytes() {
        let wire = wire::MailboxResponse {
            body: Some(wire::mailbox_response::Body::Challenge(
                wire::ChallengeResponse { nonce: vec![1; 16] },
            )),
        };
        assert_eq!(
            Response::decode(&wire.encode_to_vec()),
            Err(ProtoError::InvalidChallengeNonce(16))
        );
    }

    /// `bytes` followed by an unknown field of `padding` bytes, which protobuf
    /// decoders skip without complaint.
    fn with_unknown_field(mut bytes: Vec<u8>, padding: usize) -> Vec<u8> {
        const UNKNOWN_FIELD_TAG: u8 = (15 << 3) | 2;
        bytes.push(UNKNOWN_FIELD_TAG);
        let mut length = padding;
        while length >= 0x80 {
            bytes.push(u8::try_from(length & 0x7F).unwrap() | 0x80);
            length >>= 7;
        }
        bytes.push(u8::try_from(length).unwrap());
        bytes.resize(bytes.len() + padding, 0);
        bytes
    }

    #[test]
    fn the_largest_valid_get_and_challenge_fit_their_variant_caps() {
        let get = Request::Get(Get {
            mailbox_id: id(),
            auth_proof: vec![0xFF; MAX_AUTH_PROOF_BYTES],
            challenge_nonce: nonce(),
        });
        let bytes = get.encode().unwrap();
        assert!(bytes.len() <= MAX_GET_REQUEST_BYTES, "{}", bytes.len());
        assert_eq!(Request::decode(&bytes).unwrap(), get);

        let challenge = Request::Challenge(ChallengeRequest { mailbox_id: id() });
        let bytes = challenge.encode().unwrap();
        assert!(
            bytes.len() <= MAX_CHALLENGE_REQUEST_BYTES,
            "{}",
            bytes.len()
        );
        assert_eq!(Request::decode(&bytes).unwrap(), challenge);
    }

    #[test]
    fn a_challenge_request_padded_with_unknown_fields_is_rejected() {
        let valid = Request::Challenge(ChallengeRequest { mailbox_id: id() })
            .encode()
            .unwrap();
        let padded = with_unknown_field(valid, 10_000);
        assert_eq!(
            Request::decode(&padded),
            Err(ProtoError::TooLarge {
                len: padded.len(),
                max: MAX_CHALLENGE_REQUEST_BYTES
            })
        );
    }

    #[test]
    fn a_get_padded_with_unknown_fields_is_rejected() {
        let valid = Request::Get(Get {
            mailbox_id: id(),
            auth_proof: vec![0; 64],
            challenge_nonce: nonce(),
        })
        .encode()
        .unwrap();
        let padded = with_unknown_field(valid, 100_000);
        assert_eq!(
            Request::decode(&padded),
            Err(ProtoError::TooLarge {
                len: padded.len(),
                max: MAX_GET_REQUEST_BYTES
            })
        );
    }

    #[test]
    fn a_put_may_still_use_the_full_request_size() {
        // The variant caps do not shrink the blob path.
        let put = Request::Put(Put {
            mailbox_id: id(),
            blob: vec![1; MAX_BLOB_BYTES],
            replica: false,
        });
        let bytes = put.encode().unwrap();
        assert!(bytes.len() > MAX_GET_REQUEST_BYTES);
        assert_eq!(Request::decode(&bytes).unwrap(), put);
    }
}
