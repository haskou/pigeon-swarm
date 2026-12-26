// SPDX-License-Identifier: AGPL-3.0-only
//! The responses of `/pigeon/directory/0` (ADR 0014 section 2.2), typed, with
//! the same order as a request: the cap of the kind of response before protobuf,
//! the body as the one field of the envelope before protobuf (a response that
//! starts as a large kind could otherwise carry a second body that protobuf
//! keeps), the canonical re-encode check, then the fields. A client decodes what
//! a node sent with [`DirectoryResponse::decode`]; a node builds its answer from
//! a [`DirectoryResponse`] and [`encode`](DirectoryResponse::encode) checks the
//! caps on what it sends too.

use prost::Message as _;

use super::access;
use super::handles::{self, HandlePublishOutcome};
use super::limits::fits_record_field;
use super::request::check_one_body_field;
use super::wire::{self, directory_response::Body};
use super::{DeviceBundle, DirectoryWireError, OneTimePrekey, WireField, caps};
use crate::identity_records::{ACCOUNT_ID_BYTES, NetworkId};

pub use super::wire::ErrorCode;

/// A response of `/pigeon/directory/0`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum DirectoryResponse {
    /// `PublishRecord` took the record (or it was byte-identical): the version
    /// now stored.
    PublishRecord {
        /// The version now stored.
        version: u64,
    },
    /// `FetchRecord`: the stored bytes, unchanged, at most 65 520.
    FetchRecord {
        /// The record bytes.
        record: Vec<u8>,
    },
    /// `PublishBundle` took the bundle (or it was byte-identical).
    PublishBundle {
        /// The version now stored.
        version: u64,
    },
    /// `PublishPrekeys` took the batch (or it was byte-identical).
    PublishPrekeys {
        /// Keys now in the pool.
        stored: u32,
        /// Keys of the batch that were not added.
        rejected: u32,
    },
    /// `FetchBundle`: the bundle, with a one-time prekey only if one was handed
    /// out. Every reason to hand out none looks the same (ADR 0014 section
    /// 2.11).
    FetchBundle {
        /// The stored bundle.
        bundle: Box<DeviceBundle>,
        /// The one-time prekey handed out, if any.
        one_time_prekey: Option<OneTimePrekey>,
    },
    /// `LookupHandle` or `SearchHandles`: whole records as stored, at most 8.
    FetchHandles {
        /// The record bytes, each at most the cap of a `HandleEntry`.
        records: Vec<Vec<u8>>,
        /// Set when a further page of a search may exist: the account id to
        /// continue after.
        next_after: Option<[u8; ACCOUNT_ID_BYTES]>,
        /// The most accounts the node holds under the key that was read, 1 to
        /// 32: its own setting, which may be below the protocol maximum.
        key_capacity: u32,
    },
    /// `PublishHandle`: what the node did with the record.
    PublishHandle(HandlePublishOutcome),
    /// `OpenNetwork`: the connection is in the network it named. It does not say
    /// whether the node serves that network (ADR 0038 section 2.1).
    OpenNetwork,
    /// `ProveAccess`: the networks of the node that the account is in. A refused
    /// proof gets the list of an account that is in none (ADR 0039 section 2.1).
    ProveAccess {
        /// Strictly ascending, at most [`MAX_ACCESS_NETWORKS`](super::MAX_ACCESS_NETWORKS).
        networks: Vec<NetworkId>,
        /// The node could not read whether the account is in one more network.
        incomplete: bool,
    },
    /// The request was refused (ADR 0014 section 2.2, `ErrorResponse`).
    Error {
        /// Why.
        code: ErrorCode,
        /// The floor; present only with [`ErrorCode::Stale`].
        current: Option<u64>,
    },
}

impl DirectoryResponse {
    /// A refusal that carries no floor.
    #[must_use]
    pub const fn error(code: ErrorCode) -> Self {
        Self::Error {
            code,
            current: None,
        }
    }

    /// `STALE`, with the floor the node holds.
    #[must_use]
    pub const fn stale(current: u64) -> Self {
        Self::Error {
            code: ErrorCode::Stale,
            current: Some(current),
        }
    }

    /// Decodes an untrusted response.
    ///
    /// # Errors
    /// [`DirectoryWireError`] for the first check that fails. As for a
    /// request, before protobuf runs a first byte that is no response tag is
    /// [`DirectoryWireError::UnknownBody`], a body cut short or a length
    /// varint that does not end is [`DirectoryWireError::Malformed`], and
    /// bytes after the body (a second body of any kind) or a padded length
    /// varint are [`DirectoryWireError::NotCanonical`]. An error response with
    /// a code this build does not know is
    /// [`DirectoryWireError::InvalidField`] of [`WireField::ErrorCode`].
    pub fn decode(bytes: &[u8]) -> Result<Self, DirectoryWireError> {
        caps::check(bytes, caps::response_cap)?;
        check_one_body_field(bytes)?;
        let message =
            wire::DirectoryResponse::decode(bytes).map_err(|_| DirectoryWireError::Malformed)?;
        if message.encode_to_vec() != bytes {
            return Err(DirectoryWireError::NotCanonical);
        }
        match message.body.ok_or(DirectoryWireError::UnknownBody)? {
            Body::PublishRecord(response) => Ok(Self::PublishRecord {
                version: response.version,
            }),
            Body::FetchRecord(response) => fetch_record(response),
            Body::PublishBundle(response) => Ok(Self::PublishBundle {
                version: response.version,
            }),
            Body::PublishPrekeys(response) => Ok(Self::PublishPrekeys {
                stored: response.stored,
                rejected: response.rejected,
            }),
            Body::FetchBundle(response) => fetch_bundle(&response),
            Body::Error(response) => error(&response),
            Body::FetchHandles(response) => handles::fetch_handles_response(response),
            Body::PublishHandle(response) => handles::publish_handle_response(&response),
            Body::OpenNetwork(wire::OpenNetworkResponse {}) => Ok(Self::OpenNetwork),
            Body::ProveAccess(response) => access::response(response),
        }
    }

    /// The canonical bytes of the response.
    ///
    /// # Errors
    /// [`DirectoryWireError`] for a value that breaks a rule or a cap.
    pub fn encode(&self) -> Result<Vec<u8>, DirectoryWireError> {
        let body = match self {
            Self::PublishRecord { version } => {
                Body::PublishRecord(wire::PublishRecordResponse { version: *version })
            }
            Self::FetchRecord { record } => {
                if !fits_record_field(record.len()) {
                    return Err(DirectoryWireError::InvalidField(WireField::Record));
                }
                Body::FetchRecord(wire::FetchRecordResponse {
                    record: record.clone(),
                })
            }
            Self::PublishBundle { version } => {
                Body::PublishBundle(wire::PublishBundleResponse { version: *version })
            }
            Self::PublishPrekeys { stored, rejected } => {
                Body::PublishPrekeys(wire::PublishPrekeysResponse {
                    stored: *stored,
                    rejected: *rejected,
                })
            }
            Self::FetchBundle {
                bundle,
                one_time_prekey,
            } => Body::FetchBundle(wire::FetchBundleResponse {
                bundle: Some(bundle.to_wire()?),
                one_time_prekey: one_time_prekey.as_ref().map(OneTimePrekey::to_wire),
            }),
            Self::FetchHandles {
                records,
                next_after,
                key_capacity,
            } => Body::FetchHandles(handles::fetch_handles_message(
                records,
                next_after.as_ref(),
                *key_capacity,
            )?),
            Self::PublishHandle(outcome) => {
                Body::PublishHandle(handles::publish_handle_response_message(*outcome))
            }
            Self::OpenNetwork => Body::OpenNetwork(wire::OpenNetworkResponse {}),
            Self::ProveAccess {
                networks,
                incomplete,
            } => Body::ProveAccess(access::response_message(networks, *incomplete)?),
            Self::Error { code, current } => Body::Error(error_message(*code, *current)?),
        };
        let bytes = wire::DirectoryResponse { body: Some(body) }.encode_to_vec();
        caps::check(&bytes, caps::response_cap)?;
        Ok(bytes)
    }
}

fn fetch_record(
    response: wire::FetchRecordResponse,
) -> Result<DirectoryResponse, DirectoryWireError> {
    if !fits_record_field(response.record.len()) {
        return Err(DirectoryWireError::InvalidField(WireField::Record));
    }
    Ok(DirectoryResponse::FetchRecord {
        record: response.record,
    })
}

fn fetch_bundle(
    response: &wire::FetchBundleResponse,
) -> Result<DirectoryResponse, DirectoryWireError> {
    let bundle = response
        .bundle
        .as_ref()
        .ok_or(DirectoryWireError::UnknownBody)?;
    Ok(DirectoryResponse::FetchBundle {
        bundle: Box::new(DeviceBundle::from_wire(bundle)?),
        one_time_prekey: response
            .one_time_prekey
            .as_ref()
            .map(OneTimePrekey::from_wire)
            .transpose()?,
    })
}

/// An error response. A code this build does not know is refused, so one
/// response value has one encoding (ADR 0014 section 2.2); `current` is
/// accepted only with `STALE`.
fn error(response: &wire::ErrorResponse) -> Result<DirectoryResponse, DirectoryWireError> {
    let code = ErrorCode::try_from(response.code)
        .map_err(|_| DirectoryWireError::InvalidField(WireField::ErrorCode))?;
    let current = match (code, response.current) {
        (ErrorCode::Stale, current) => Some(current),
        (_, 0) => None,
        (_, _) => return Err(DirectoryWireError::InvalidField(WireField::Current)),
    };
    Ok(DirectoryResponse::Error { code, current })
}

fn error_message(
    code: ErrorCode,
    current: Option<u64>,
) -> Result<wire::ErrorResponse, DirectoryWireError> {
    match (code, current) {
        (ErrorCode::Stale, Some(current)) => Ok(wire::ErrorResponse {
            code: code.into(),
            current,
        }),
        (ErrorCode::Stale, None) | (_, Some(_)) => {
            Err(DirectoryWireError::InvalidField(WireField::Current))
        }
        (_, None) => Ok(wire::ErrorResponse {
            code: code.into(),
            current: 0,
        }),
    }
}
