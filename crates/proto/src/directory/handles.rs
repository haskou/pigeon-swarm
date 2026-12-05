// SPDX-License-Identifier: AGPL-3.0-only
//! The handle bodies of `/pigeon/directory/0` (spec 3.6.4): publish a
//! `HandleEntry`, look up a full-handle key, search a name key by page, and the
//! page of whole records an answer carries.
//!
//! Field rules only, in the order of the other bodies: the cap of the body
//! (`caps`) and canonical protobuf come first, then these checks. A record is
//! opaque here and cut at its cap; `pigeon-crypto` decodes and verifies it.

use super::handle_limits::{
    HANDLE_INDEX_KEY_BYTES, HANDLES_PER_RESPONSE, MAX_ACCOUNTS_PER_NAME_KEY,
};
use super::wire;
use super::{DirectoryRequest, DirectoryResponse, DirectoryWireError, WireField};
use crate::handle_entry::MAX_HANDLE_ENTRY_ENCODED;
use crate::identity_records::{ACCOUNT_ID_BYTES, NetworkId};

/// Which of the two handle indexes a key belongs to (spec 3.6.4).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HandleIndexKind {
    /// The full-handle index: name and suffix.
    FullHandle,
    /// The name-only index, for a search by bare name.
    Name,
}

impl HandleIndexKind {
    /// The protobuf value.
    #[must_use]
    pub const fn to_wire(self) -> wire::HandleIndexKind {
        match self {
            Self::FullHandle => wire::HandleIndexKind::FullHandle,
            Self::Name => wire::HandleIndexKind::Name,
        }
    }

    /// The kind of a protobuf integer; `None` for `UNSPECIFIED` and for a
    /// number outside the closed list.
    #[must_use]
    pub fn from_wire(value: i32) -> Option<Self> {
        match wire::HandleIndexKind::try_from(value).ok()? {
            wire::HandleIndexKind::Unspecified => None,
            wire::HandleIndexKind::FullHandle => Some(Self::FullHandle),
            wire::HandleIndexKind::Name => Some(Self::Name),
        }
    }
}

/// The check of the refusal order that refused a handle record (spec 3.6.4).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HandleRefusedStep {
    /// Size, layout, kind byte or canonical form (steps 1 to 3).
    Encoding,
    /// The name is not canonical or is reserved (step 4).
    Name,
    /// The entry is for another network (step 4).
    Network,
    /// `published_at` is in the future or older than the lifetime (step 4).
    Time,
    /// A key is not canonical (steps 5 and 6).
    Keys,
    /// The keys do not belong to the account (step 7).
    Account,
    /// The record is not under its own key (step 8).
    IndexKey,
    /// A signature does not verify (steps 9 and 10).
    Signature,
    /// The node does not take this identity or this network.
    NotAdmitted,
}

impl HandleRefusedStep {
    const fn to_wire(self) -> wire::HandleRefusedStep {
        match self {
            Self::Encoding => wire::HandleRefusedStep::Encoding,
            Self::Name => wire::HandleRefusedStep::Name,
            Self::Network => wire::HandleRefusedStep::Network,
            Self::Time => wire::HandleRefusedStep::Time,
            Self::Keys => wire::HandleRefusedStep::Keys,
            Self::Account => wire::HandleRefusedStep::Account,
            Self::IndexKey => wire::HandleRefusedStep::IndexKey,
            Self::Signature => wire::HandleRefusedStep::Signature,
            Self::NotAdmitted => wire::HandleRefusedStep::NotAdmitted,
        }
    }

    fn from_wire(value: i32) -> Option<Self> {
        Some(match wire::HandleRefusedStep::try_from(value).ok()? {
            wire::HandleRefusedStep::Unspecified => return None,
            wire::HandleRefusedStep::Encoding => Self::Encoding,
            wire::HandleRefusedStep::Name => Self::Name,
            wire::HandleRefusedStep::Network => Self::Network,
            wire::HandleRefusedStep::Time => Self::Time,
            wire::HandleRefusedStep::Keys => Self::Keys,
            wire::HandleRefusedStep::Account => Self::Account,
            wire::HandleRefusedStep::IndexKey => Self::IndexKey,
            wire::HandleRefusedStep::Signature => Self::Signature,
            wire::HandleRefusedStep::NotAdmitted => Self::NotAdmitted,
        })
    }
}

/// What a node did with a published handle record (spec 3.6.4, "Typed
/// outcomes"): the one list the node's store, the wire and the client share.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[must_use = "every outcome is an answer to the publisher"]
pub enum HandlePublishOutcome {
    /// The record is stored.
    Stored {
        /// The version now held under the key.
        version: u64,
    },
    /// The same bytes were already held; no signature was checked.
    AlreadyHeld {
        /// The version held.
        version: u64,
    },
    /// The version is not higher, `published_at` is lower, or the version is
    /// equal but the bytes differ (a replay).
    Stale {
        /// The version the node holds under the key.
        current: u64,
    },
    /// The key holds the most accounts it may and the account holds nothing
    /// under it.
    KeyFull,
    /// The account holds the most records it may in the network.
    AccountCapReached,
    /// The handle entries of the network take their whole share of the
    /// node's quota.
    ShareFull,
    /// The node is at its identity limit and does not know the account.
    IdentityLimitReached,
    /// A check of the refusal order failed.
    Refused(HandleRefusedStep),
}

impl HandlePublishOutcome {
    /// Whether the node holds the record after this answer: it was stored or
    /// was already held.
    #[must_use]
    pub const fn is_held(&self) -> bool {
        matches!(self, Self::Stored { .. } | Self::AlreadyHeld { .. })
    }
}

fn network_id(bytes: &[u8]) -> Result<NetworkId, DirectoryWireError> {
    NetworkId::new(bytes.to_vec())
        .map_err(|_| DirectoryWireError::InvalidField(WireField::NetworkId))
}

fn index_key(bytes: &[u8]) -> Result<[u8; HANDLE_INDEX_KEY_BYTES], DirectoryWireError> {
    bytes
        .try_into()
        .map_err(|_| DirectoryWireError::InvalidField(WireField::IndexKey))
}

/// The cursor of a search: absent for the first page, else an account id.
fn after_account_id(bytes: &[u8]) -> Result<Option<[u8; ACCOUNT_ID_BYTES]>, DirectoryWireError> {
    if bytes.is_empty() {
        return Ok(None);
    }
    bytes
        .try_into()
        .map(Some)
        .map_err(|_| DirectoryWireError::InvalidField(WireField::AfterAccountId))
}

fn record(bytes: &[u8]) -> Result<(), DirectoryWireError> {
    if bytes.len() > MAX_HANDLE_ENTRY_ENCODED {
        return Err(DirectoryWireError::InvalidField(WireField::Record));
    }
    Ok(())
}

pub(super) fn publish_handle_request(
    request: &wire::PublishHandleRequest,
) -> Result<DirectoryRequest, DirectoryWireError> {
    record(&request.record)?;
    Ok(DirectoryRequest::PublishHandle {
        index_kind: HandleIndexKind::from_wire(request.index_kind)
            .ok_or(DirectoryWireError::InvalidField(WireField::HandleIndexKind))?,
        network_id: network_id(&request.network_id)?,
        index_key: index_key(&request.index_key)?,
        record: request.record.clone(),
    })
}

pub(super) fn lookup_handle_request(
    request: &wire::LookupHandleRequest,
) -> Result<DirectoryRequest, DirectoryWireError> {
    Ok(DirectoryRequest::LookupHandle {
        network_id: network_id(&request.network_id)?,
        index_key: index_key(&request.index_key)?,
    })
}

pub(super) fn search_handles_request(
    request: &wire::SearchHandlesRequest,
) -> Result<DirectoryRequest, DirectoryWireError> {
    Ok(DirectoryRequest::SearchHandles {
        network_id: network_id(&request.network_id)?,
        name_key: index_key(&request.name_key)?,
        after_account_id: after_account_id(&request.after_account_id)?,
    })
}

/// The wire body of a publish; the caller has a typed request, so only the
/// record can break a rule.
pub(super) fn publish_handle_message(
    index_kind: HandleIndexKind,
    network_id: &NetworkId,
    index_key: &[u8; HANDLE_INDEX_KEY_BYTES],
    record_bytes: &[u8],
) -> Result<wire::PublishHandleRequest, DirectoryWireError> {
    record(record_bytes)?;
    Ok(wire::PublishHandleRequest {
        index_kind: index_kind.to_wire().into(),
        network_id: network_id.as_bytes().to_vec(),
        index_key: index_key.to_vec(),
        record: record_bytes.to_vec(),
    })
}

pub(super) fn lookup_handle_message(
    network_id: &NetworkId,
    index_key: &[u8; HANDLE_INDEX_KEY_BYTES],
) -> wire::LookupHandleRequest {
    wire::LookupHandleRequest {
        network_id: network_id.as_bytes().to_vec(),
        index_key: index_key.to_vec(),
    }
}

pub(super) fn search_handles_message(
    network_id: &NetworkId,
    name_key: &[u8; HANDLE_INDEX_KEY_BYTES],
    after_account_id: Option<&[u8; ACCOUNT_ID_BYTES]>,
) -> wire::SearchHandlesRequest {
    wire::SearchHandlesRequest {
        network_id: network_id.as_bytes().to_vec(),
        name_key: name_key.to_vec(),
        after_account_id: after_account_id.map(|id| id.to_vec()).unwrap_or_default(),
    }
}

/// The records of a page: at most [`HANDLES_PER_RESPONSE`], each within the
/// record cap, so the message cannot outgrow
/// [`MAX_FETCH_HANDLES_RESPONSE_BYTES`](super::handle_limits::MAX_FETCH_HANDLES_RESPONSE_BYTES).
fn check_page(records: &[Vec<u8>], key_capacity: u32) -> Result<(), DirectoryWireError> {
    if records.len() > HANDLES_PER_RESPONSE {
        return Err(DirectoryWireError::InvalidField(WireField::Records));
    }
    let capacity = usize::try_from(key_capacity).unwrap_or(usize::MAX);
    if !(1..=MAX_ACCOUNTS_PER_NAME_KEY).contains(&capacity) {
        return Err(DirectoryWireError::InvalidField(WireField::KeyCapacity));
    }
    records.iter().try_for_each(|bytes| record(bytes))
}

pub(super) fn fetch_handles_response(
    response: wire::FetchHandlesResponse,
) -> Result<DirectoryResponse, DirectoryWireError> {
    check_page(&response.records, response.key_capacity)?;
    Ok(DirectoryResponse::FetchHandles {
        records: response.records,
        next_after: after_account_id(&response.next_after_account_id)?,
        key_capacity: response.key_capacity,
    })
}

pub(super) fn fetch_handles_message(
    records: &[Vec<u8>],
    next_after: Option<&[u8; ACCOUNT_ID_BYTES]>,
    key_capacity: u32,
) -> Result<wire::FetchHandlesResponse, DirectoryWireError> {
    check_page(records, key_capacity)?;
    Ok(wire::FetchHandlesResponse {
        records: records.to_vec(),
        next_after_account_id: next_after.map(|id| id.to_vec()).unwrap_or_default(),
        key_capacity,
    })
}

pub(super) fn publish_handle_response(
    response: &wire::PublishHandleResponse,
) -> Result<DirectoryResponse, DirectoryWireError> {
    use wire::HandlePublishResult as Result_;
    let result = Result_::try_from(response.result)
        .map_err(|_| DirectoryWireError::InvalidField(WireField::HandleResult))?;
    let with_version = matches!(
        result,
        Result_::Stored | Result_::AlreadyHeld | Result_::Stale
    );
    if (response.version != 0 && !with_version)
        || (result == Result_::Refused) != (response.step != 0)
    {
        return Err(DirectoryWireError::InvalidField(WireField::HandleResult));
    }
    let version = response.version;
    let outcome = match result {
        Result_::Unspecified => {
            return Err(DirectoryWireError::InvalidField(WireField::HandleResult));
        }
        Result_::Stored => HandlePublishOutcome::Stored { version },
        Result_::AlreadyHeld => HandlePublishOutcome::AlreadyHeld { version },
        Result_::Stale => HandlePublishOutcome::Stale { current: version },
        Result_::KeyFull => HandlePublishOutcome::KeyFull,
        Result_::AccountCapReached => HandlePublishOutcome::AccountCapReached,
        Result_::ShareFull => HandlePublishOutcome::ShareFull,
        Result_::IdentityLimitReached => HandlePublishOutcome::IdentityLimitReached,
        Result_::Refused => HandlePublishOutcome::Refused(
            HandleRefusedStep::from_wire(response.step)
                .ok_or(DirectoryWireError::InvalidField(WireField::HandleResult))?,
        ),
    };
    Ok(DirectoryResponse::PublishHandle(outcome))
}

pub(super) fn publish_handle_response_message(
    outcome: HandlePublishOutcome,
) -> wire::PublishHandleResponse {
    use wire::HandlePublishResult as Result_;
    let (result, version, step) = match outcome {
        HandlePublishOutcome::Stored { version } => (Result_::Stored, version, None),
        HandlePublishOutcome::AlreadyHeld { version } => (Result_::AlreadyHeld, version, None),
        HandlePublishOutcome::Stale { current } => (Result_::Stale, current, None),
        HandlePublishOutcome::KeyFull => (Result_::KeyFull, 0, None),
        HandlePublishOutcome::AccountCapReached => (Result_::AccountCapReached, 0, None),
        HandlePublishOutcome::ShareFull => (Result_::ShareFull, 0, None),
        HandlePublishOutcome::IdentityLimitReached => (Result_::IdentityLimitReached, 0, None),
        HandlePublishOutcome::Refused(step) => (Result_::Refused, 0, Some(step)),
    };
    wire::PublishHandleResponse {
        result: result.into(),
        version,
        step: step.map_or(0, |step| i32::from(step.to_wire())),
    }
}
