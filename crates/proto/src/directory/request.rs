// SPDX-License-Identifier: AGPL-3.0-only
//! The requests of `/pigeon/directory/0` (ADR 0014 section 2.2): typed values
//! built from untrusted bytes in the order of section 2.5 steps 1 and 2.
//!
//! 1. Size, before protobuf: the stream cap and the cap of the kind of request
//!    ([`caps`]); a first byte that is no request tag is refused here.
//! 2. One body field, before protobuf: the body named by the first byte spans
//!    the whole message; a `publish_prekeys` body is walked for its
//!    `one_time_prekeys` count.
//! 3. Protobuf, then the canonical re-encode check (ADR 0011 section 2.6).
//! 4. Fields: exact lengths, a `device_id` outside 1 to 127 refused as its
//!    `uint32`, a closed record kind, [`DeviceBundle`] and [`PrekeyBatch`].
//!
//! No cryptography here (ADR 0004). Notes: ADR 0014 section 2.6.3,
//! `directory/request.rs`.

use prost::Message as _;

use super::handle_limits::HANDLE_INDEX_KEY_BYTES;
use super::handles::{self, HandleIndexKind};
use super::limits::{MAX_DEVICE_BUNDLE_BYTES, fits_record_field};
use super::wire::{self, directory_request::Body};
use super::{
    DeviceBundle, DirectoryWireError, PrekeyBatch, ProveAccess, RecordKind, WireField, caps,
};
use crate::identity_records::{ACCOUNT_ID_BYTES, MAX_DEVICE_ID, NetworkId};

/// A request of `/pigeon/directory/0`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum DirectoryRequest {
    /// `PublishRecord`: an `IdentityDoc`, `DeviceList` or `Profile`, exactly as
    /// `identity_records` encodes it. The node decodes and verifies it.
    PublishRecord {
        /// Which record it claims to be.
        kind: RecordKind,
        /// The record bytes, at most 65 520 of them.
        record: Vec<u8>,
    },
    /// `FetchRecord`: the stored bytes of the account's record of `kind`.
    FetchRecord {
        /// Which record is asked for.
        kind: RecordKind,
        /// The account (32 bytes).
        account_id: [u8; ACCOUNT_ID_BYTES],
    },
    /// `PublishBundle`: the static part of a device bundle.
    PublishBundle(Box<DeviceBundle>),
    /// `PublishPrekeys`: a signed batch of one-time prekeys (0 to 100).
    PublishPrekeys(Box<PrekeyBatch>),
    /// `FetchBundle`: fetch-and-consume (ADR 0014 sections 2.6, 2.7).
    FetchBundle {
        /// The account (32 bytes).
        account_id: [u8; ACCOUNT_ID_BYTES],
        /// The device, in `1..=127`.
        device_id: u8,
    },
    /// `PublishHandle`: a `HandleEntry` under one index key of the network of the
    /// connection (spec 3.6.4). The node recomputes the key from the entry and
    /// compares.
    PublishHandle {
        /// Which index the key belongs to.
        index_kind: HandleIndexKind,
        /// The key the entry is sent under (32 bytes).
        index_key: [u8; HANDLE_INDEX_KEY_BYTES],
        /// The record bytes, at most the cap of a `HandleEntry`.
        record: Vec<u8>,
    },
    /// `LookupHandle`: every record under one full-handle key (at most 8).
    LookupHandle {
        /// The full-handle key (32 bytes).
        index_key: [u8; HANDLE_INDEX_KEY_BYTES],
    },
    /// `SearchHandles`: one page of the records under a name key, in order of
    /// account id.
    SearchHandles {
        /// The name key (32 bytes).
        name_key: [u8; HANDLE_INDEX_KEY_BYTES],
        /// Start after this account; `None` for the first page.
        after_account_id: Option<[u8; ACCOUNT_ID_BYTES]>,
    },
    /// `OpenNetwork`: every later request and stream of this connection is for
    /// this network (ADR 0038 section 2.1). Never the public network, which is
    /// the network of a connection that opens none.
    OpenNetwork {
        /// The network, compared byte for byte.
        network_id: NetworkId,
    },
    /// `ProveAccess`: the proof of an account on this connection (ADR 0039 section
    /// 2.1).
    ProveAccess(Box<ProveAccess>),
    /// Bytes that fit the stream cap but are not a valid request. **Produced
    /// only by [`DirectoryRequest::decode`], never sent** ([`encode`]
    /// refuses it): it lets the node answer `INVALID` (ADR 0014 section 2.2)
    /// instead of leaving the requester to time out. Carries no content.
    ///
    /// [`encode`]: DirectoryRequest::encode
    Unreadable(DirectoryWireError),
    /// An `OpenNetwork` that breaks a rule, its size included. Like
    /// [`DirectoryRequest::Unreadable`] it is only decoded and never sent; it is
    /// kept apart because the node also closes the connection it came on.
    UnreadableOpenNetwork(DirectoryWireError),
}

impl DirectoryRequest {
    /// Decodes an untrusted request.
    ///
    /// # Errors
    /// [`DirectoryWireError`] for the first check that fails; nothing past the
    /// failed check was read. Before protobuf runs, a first byte that is no
    /// request tag is [`DirectoryWireError::UnknownBody`], a body cut short or
    /// a length varint that does not end is [`DirectoryWireError::Malformed`],
    /// and bytes after the body or a padded length varint are
    /// [`DirectoryWireError::NotCanonical`]. A `publish_prekeys` body is walked
    /// for its `one_time_prekeys` count before protobuf, and refused over the
    /// cap as [`DirectoryWireError::Content`].
    pub fn decode(bytes: &[u8]) -> Result<Self, DirectoryWireError> {
        caps::check(bytes, caps::request_cap)?;
        check_one_body_field(bytes)?;
        if bytes.first() == Some(&caps::TAG_PUBLISH_PREKEYS) {
            check_publish_prekeys_entries(bytes)?;
        }
        let message =
            wire::DirectoryRequest::decode(bytes).map_err(|_| DirectoryWireError::Malformed)?;
        if message.encode_to_vec() != bytes {
            return Err(DirectoryWireError::NotCanonical);
        }
        match message.body.ok_or(DirectoryWireError::UnknownBody)? {
            Body::PublishRecord(request) => publish_record(&request),
            Body::FetchRecord(request) => fetch_record(&request),
            Body::PublishBundle(request) => publish_bundle(&request),
            Body::PublishPrekeys(request) => Ok(Self::PublishPrekeys(Box::new(
                PrekeyBatch::from_wire(&request)?,
            ))),
            Body::FetchBundle(request) => fetch_bundle(&request),
            Body::PublishHandle(request) => handles::publish_handle_request(&request),
            Body::LookupHandle(request) => handles::lookup_handle_request(&request),
            Body::SearchHandles(request) => handles::search_handles_request(&request),
            Body::OpenNetwork(request) => open_network(request),
            Body::ProveAccess(request) => Ok(Self::ProveAccess(Box::new(ProveAccess::from_wire(
                &request,
            )?))),
        }
    }

    /// As [`decode`](Self::decode), with a request that fits the stream cap but
    /// is not valid kept as [`DirectoryRequest::Unreadable`]. Only a message
    /// over a cap is an error: the rest of its stream was not read. An
    /// `OpenNetwork` that is refused for any reason, its cap included, is
    /// [`DirectoryRequest::UnreadableOpenNetwork`]: a client that named a
    /// network must not go on in the public one.
    ///
    /// # Errors
    /// [`DirectoryWireError::TooLarge`].
    pub fn decode_or_unreadable(bytes: &[u8]) -> Result<Self, DirectoryWireError> {
        match Self::decode(bytes) {
            Err(error) if bytes.first() == Some(&caps::TAG_OPEN_NETWORK) => {
                Ok(Self::UnreadableOpenNetwork(error))
            }
            Err(error @ DirectoryWireError::TooLarge { .. }) => Err(error),
            Err(error) => Ok(Self::Unreadable(error)),
            Ok(request) => Ok(request),
        }
    }

    /// The canonical bytes of the request.
    ///
    /// # Errors
    /// [`DirectoryWireError`] for a value that breaks a rule or a cap, and for
    /// the two forms that are only decoded.
    pub fn encode(&self) -> Result<Vec<u8>, DirectoryWireError> {
        let body = match self {
            Self::PublishRecord { kind, record } => {
                check_record_field(record)?;
                Body::PublishRecord(wire::PublishRecordRequest {
                    kind: kind.to_wire().into(),
                    record: record.clone(),
                })
            }
            Self::FetchRecord { kind, account_id } => Body::FetchRecord(wire::FetchRecordRequest {
                kind: kind.to_wire().into(),
                account_id: account_id.to_vec(),
            }),
            Self::PublishBundle(bundle) => Body::PublishBundle(wire::PublishBundleRequest {
                bundle: Some(bundle.to_wire()?),
            }),
            Self::PublishPrekeys(batch) => Body::PublishPrekeys(batch.to_wire()?),
            Self::FetchBundle {
                account_id,
                device_id,
            } => Body::FetchBundle(wire::FetchBundleRequest {
                account_id: account_id.to_vec(),
                device_id: u32::from(*device_id),
            }),
            Self::PublishHandle {
                index_kind,
                index_key,
                record,
            } => Body::PublishHandle(handles::publish_handle_message(
                *index_kind,
                index_key,
                record,
            )?),
            Self::LookupHandle { index_key } => {
                Body::LookupHandle(handles::lookup_handle_message(index_key))
            }
            Self::SearchHandles {
                name_key,
                after_account_id,
            } => Body::SearchHandles(handles::search_handles_message(
                name_key,
                after_account_id.as_ref(),
            )),
            Self::OpenNetwork { network_id } => {
                check_not_public(network_id)?;
                Body::OpenNetwork(wire::OpenNetworkRequest {
                    network_id: network_id.as_bytes().to_vec(),
                })
            }
            Self::ProveAccess(proof) => Body::ProveAccess(proof.to_wire()),
            Self::Unreadable(_) | Self::UnreadableOpenNetwork(_) => {
                return Err(DirectoryWireError::NotSendable);
            }
        };
        let bytes = wire::DirectoryRequest { body: Some(body) }.encode_to_vec();
        caps::check(&bytes, caps::request_cap)?;
        Ok(bytes)
    }
}

/// Checks, before protobuf runs, that the body whose tag is `bytes[0]` is the
/// only field of the envelope: its length varint is minimal and the body ends
/// exactly at the end of the bytes (ADR 0014 section 2.8). The check itself is
/// [`crate::one_body::check_one_body_field`], shared with the mailbox
/// decoder; this maps its two refusals to [`DirectoryWireError`]. A request and
/// a response use it alike.
///
/// Why: a protobuf `oneof` keeps the last body it reads, so the first byte
/// alone does not fix the variant. A small-cap body (a fetch, 128 bytes)
/// followed by a second body (a batch with many empty `one_time_prekeys`)
/// passes the cap of the first, and protobuf would allocate every entry of
/// the second before the field checks refuse it. The canonical envelope has
/// one field, so nothing the re-encode check accepts is refused here.
///
/// The caller has run [`caps::check`], so `bytes` is not empty and
/// `bytes[0]` is a message tag.
///
/// # Errors
/// [`DirectoryWireError::Malformed`] for a length varint that does not end or
/// does not fit 64 bits, or a body longer than the bytes;
/// [`DirectoryWireError::NotCanonical`] for a padded varint or bytes after
/// the body.
pub(super) fn check_one_body_field(bytes: &[u8]) -> Result<(), DirectoryWireError> {
    crate::one_body::check_one_body_field(bytes).map_err(DirectoryWireError::from)
}

/// Counts the `one_time_prekeys` entries of a `publish_prekeys` envelope before
/// protobuf runs: protobuf collects every entry of the repeated field, and an
/// empty entry costs two bytes on the wire but a whole `OneTimePrekey` in
/// memory. The walk itself is
/// [`PrekeyBatch::check_publish_prekeys_entry_count`].
///
/// The caller has run [`caps::check`] and [`check_one_body_field`], so the body
/// is the one field of the envelope and
/// [`crate::one_body::one_body_contents`] cannot fail here.
///
/// # Errors
/// [`DirectoryWireError::Content`] for a count over the cap or a body the walk
/// cannot read, before protobuf reads anything.
fn check_publish_prekeys_entries(bytes: &[u8]) -> Result<(), DirectoryWireError> {
    let body = crate::one_body::one_body_contents(bytes)?;
    PrekeyBatch::check_publish_prekeys_entry_count(body)?;
    Ok(())
}

fn check_record_field(record: &[u8]) -> Result<(), DirectoryWireError> {
    if !fits_record_field(record.len()) {
        return Err(DirectoryWireError::InvalidField(WireField::Record));
    }
    Ok(())
}

fn record_kind(value: i32) -> Result<RecordKind, DirectoryWireError> {
    RecordKind::from_wire(value).ok_or(DirectoryWireError::InvalidField(WireField::RecordKind))
}

fn account_id(bytes: &[u8]) -> Result<[u8; ACCOUNT_ID_BYTES], DirectoryWireError> {
    bytes
        .try_into()
        .map_err(|_| DirectoryWireError::InvalidField(WireField::AccountId))
}

/// A device id as received, a `uint32`, before it is narrowed (ADR 0014
/// section 2.5 step 2): 257 never wraps to 1.
pub(super) fn device_id(value: u32) -> Result<u8, DirectoryWireError> {
    u8::try_from(value)
        .ok()
        .filter(|id| (1..=MAX_DEVICE_ID).contains(id))
        .ok_or(DirectoryWireError::InvalidField(WireField::DeviceId))
}

fn publish_record(
    request: &wire::PublishRecordRequest,
) -> Result<DirectoryRequest, DirectoryWireError> {
    check_record_field(&request.record)?;
    Ok(DirectoryRequest::PublishRecord {
        kind: record_kind(request.kind)?,
        record: request.record.clone(),
    })
}

fn fetch_record(
    request: &wire::FetchRecordRequest,
) -> Result<DirectoryRequest, DirectoryWireError> {
    Ok(DirectoryRequest::FetchRecord {
        kind: record_kind(request.kind)?,
        account_id: account_id(&request.account_id)?,
    })
}

fn publish_bundle(
    request: &wire::PublishBundleRequest,
) -> Result<DirectoryRequest, DirectoryWireError> {
    let bundle = request
        .bundle
        .as_ref()
        .ok_or(DirectoryWireError::UnknownBody)?;
    // The cap of the bundle itself (ADR 0014 section 2.8), before its fields.
    let len = bundle.encoded_len();
    if len > MAX_DEVICE_BUNDLE_BYTES {
        return Err(DirectoryWireError::TooLarge {
            len,
            max: MAX_DEVICE_BUNDLE_BYTES,
        });
    }
    Ok(DirectoryRequest::PublishBundle(Box::new(
        DeviceBundle::from_wire(bundle)?,
    )))
}

fn fetch_bundle(
    request: &wire::FetchBundleRequest,
) -> Result<DirectoryRequest, DirectoryWireError> {
    Ok(DirectoryRequest::FetchBundle {
        account_id: account_id(&request.account_id)?,
        device_id: device_id(request.device_id)?,
    })
}

/// The public network has one spelling: a connection that opens none. An
/// `OpenNetwork` that names it is refused, sent or received.
fn check_not_public(network_id: &NetworkId) -> Result<(), DirectoryWireError> {
    if network_id.is_public() {
        return Err(DirectoryWireError::InvalidField(WireField::NetworkId));
    }
    Ok(())
}

fn open_network(request: wire::OpenNetworkRequest) -> Result<DirectoryRequest, DirectoryWireError> {
    let network_id = NetworkId::new(request.network_id)
        .map_err(|_| DirectoryWireError::InvalidField(WireField::NetworkId))?;
    check_not_public(&network_id)?;
    Ok(DirectoryRequest::OpenNetwork { network_id })
}
