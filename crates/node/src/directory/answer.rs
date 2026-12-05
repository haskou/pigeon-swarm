// SPDX-License-Identifier: AGPL-3.0-only
//! What the node answers for each outcome of a record store (ADR 0014 section 2.2,
//! `ErrorCode`). Every variant of every outcome maps to one answer, with no catch-all
//! arm, so a new outcome does not compile until it is mapped here.
//!
//! | Outcome | Answer |
//! |---|---|
//! | accepted, byte-identical retry | the success response with the version (or pool size) |
//! | `Stale`, `Conflict`, `UnknownAccount`, `DeviceNotActive` | `STALE` (with `current`), `CONFLICT`, `UNKNOWN_ACCOUNT`, `DEVICE_NOT_ACTIVE` |
//! | `Invalid`, `FormatRefused` (a format below the account's ratchet: a code of its own would show that the ratchet exists, ADR 0014 section 2.9.1) | `INVALID` |
//! | `RegistrationClosed`, `QuotaExceeded`, `NetworkNotListed` | `REGISTRATION_CLOSED`, `QUOTA_EXCEEDED`, `NETWORK_NOT_LISTED` |
//! | a handle record | `PublishHandle` with the typed outcome (stored, already held, stale, a full key, the account cap, the share, the identity limit, or the refused step); nothing is evicted |
//! | a store failure ([`RecordStoreError`]) | `INTERNAL` |
//! | the verification gate is full | no answer: the stream ends with no bytes (spec 4.5) |
//! | nothing stored for a fetch | `NOT_FOUND` |

use pigeon_proto::directory::{DirectoryResponse, ErrorCode};

use crate::records::bundle::BundlePublishOutcome;
use crate::records::device_list::PublishOutcome;
use crate::records::handle_entry::{HandlePage, HandlePublishOutcome};
use crate::records::identity_doc::AdmissionRefusal;
use crate::records::prekeys::PrekeyPublishOutcome;
use crate::records::{RecordPublishOutcome, RecordStoreError, Refusal};

/// The wire code of [`AdmissionRefusal::NetworkNotListed`] (a first document
/// that lists no network this node serves): `NETWORK_NOT_LISTED`, value 10,
/// decided by the technical director (ADR 0014 sections 2.2 and 2.4). An
/// earlier reader maps the unknown value to `UNSPECIFIED`.
pub const NETWORK_NOT_LISTED_CODE: ErrorCode = ErrorCode::NetworkNotListed;

/// The code of a refused first `IdentityDoc`.
#[must_use]
pub const fn admission_code(refusal: AdmissionRefusal) -> ErrorCode {
    match refusal {
        AdmissionRefusal::RegistrationClosed => ErrorCode::RegistrationClosed,
        AdmissionRefusal::QuotaExceeded => ErrorCode::QuotaExceeded,
        AdmissionRefusal::NetworkNotListed => NETWORK_NOT_LISTED_CODE,
    }
}

/// The answer to a refusal of a bundle or a prekey batch.
const fn refusal_code(refusal: Refusal) -> ErrorCode {
    match refusal {
        Refusal::UnknownAccount => ErrorCode::UnknownAccount,
        Refusal::DeviceNotActive => ErrorCode::DeviceNotActive,
        Refusal::Invalid(_) => ErrorCode::Invalid,
    }
}

/// The answer to a published `IdentityDoc` or `Profile`.
#[must_use]
pub fn record_outcome(outcome: RecordPublishOutcome) -> DirectoryResponse {
    match outcome {
        RecordPublishOutcome::Accepted { version }
        | RecordPublishOutcome::Identical { version } => {
            DirectoryResponse::PublishRecord { version }
        }
        RecordPublishOutcome::Stale { current } => DirectoryResponse::stale(current),
        RecordPublishOutcome::FormatRefused | RecordPublishOutcome::Invalid(_) => {
            DirectoryResponse::error(ErrorCode::Invalid)
        }
        RecordPublishOutcome::UnknownAccount => DirectoryResponse::error(ErrorCode::UnknownAccount),
        RecordPublishOutcome::Refused(refusal) => DirectoryResponse::error(admission_code(refusal)),
    }
}

/// The answer to a published handle record: the typed outcome, as the wire
/// carries it (spec 3.6.4, "Typed outcomes").
#[must_use]
pub const fn handle_outcome(outcome: HandlePublishOutcome) -> DirectoryResponse {
    DirectoryResponse::PublishHandle(outcome)
}

/// The answer to a lookup or a search: the page as stored.
#[must_use]
pub fn handle_page(page: HandlePage) -> DirectoryResponse {
    DirectoryResponse::FetchHandles {
        records: page.records,
        next_after: page.next_after,
        key_capacity: page.key_capacity,
    }
}

/// The answer to a published `DeviceList`.
#[must_use]
pub fn device_list_outcome(outcome: PublishOutcome) -> DirectoryResponse {
    match outcome {
        PublishOutcome::Accepted { version } | PublishOutcome::Identical { version } => {
            DirectoryResponse::PublishRecord { version }
        }
        PublishOutcome::Stale { current } => DirectoryResponse::stale(current),
        PublishOutcome::Conflict => DirectoryResponse::error(ErrorCode::Conflict),
        PublishOutcome::FormatRefused | PublishOutcome::Invalid(_) => {
            DirectoryResponse::error(ErrorCode::Invalid)
        }
        PublishOutcome::UnknownAccount => DirectoryResponse::error(ErrorCode::UnknownAccount),
    }
}

/// The answer to a published device bundle.
#[must_use]
pub fn bundle_outcome(outcome: BundlePublishOutcome) -> DirectoryResponse {
    match outcome {
        BundlePublishOutcome::Accepted { version }
        | BundlePublishOutcome::Identical { version } => {
            DirectoryResponse::PublishBundle { version }
        }
        BundlePublishOutcome::Stale { current } => DirectoryResponse::stale(current),
        BundlePublishOutcome::Refused(refusal) => DirectoryResponse::error(refusal_code(refusal)),
    }
}

/// The answer to a published batch of one-time prekeys. A byte-identical retry
/// repeats the rejected count of the original batch and the pool size now (ADR
/// 0014 section 2.6 rule 3).
#[must_use]
pub fn prekey_outcome(outcome: PrekeyPublishOutcome) -> DirectoryResponse {
    match outcome {
        PrekeyPublishOutcome::Stored { stored, rejected }
        | PrekeyPublishOutcome::Identical { stored, rejected } => {
            DirectoryResponse::PublishPrekeys { stored, rejected }
        }
        PrekeyPublishOutcome::Stale { current } => DirectoryResponse::stale(current),
        PrekeyPublishOutcome::Refused(refusal) => DirectoryResponse::error(refusal_code(refusal)),
    }
}

/// The answer for the result of a store call: the response, `None` for a request
/// that is dropped because the verification gate is full, `INTERNAL` for any
/// other failure. A full gate is a load shed, not a fault: it is never
/// `INTERNAL` (which would log an error for every dropped request) and says
/// nothing about the record (spec 4.5).
#[must_use]
pub fn store_result(
    result: Result<DirectoryResponse, RecordStoreError>,
) -> Option<DirectoryResponse> {
    match result {
        Ok(response) => Some(response),
        Err(RecordStoreError::VerificationsBusy) => None,
        Err(error) => Some(store_failure(&error)),
    }
}

/// The answer when a store could not answer: `INTERNAL`, and a log line that
/// names the failure kind. The error text is a fixed sentence, never a key, a
/// signature or a record byte (`RecordStoreError`).
pub fn store_failure(error: &RecordStoreError) -> DirectoryResponse {
    tracing::error!(%error, "directory request failed in the record store");
    DirectoryResponse::error(ErrorCode::Internal)
}
