// SPDX-License-Identifier: AGPL-3.0-only
//! What the node answers for each outcome of a record store (ADR 0014 section
//! 2.2, `ErrorCode`). Every variant of every outcome type maps to one answer;
//! the `match` expressions have no catch-all arm, so a new outcome does not
//! compile until it is mapped here.
//!
//! | Outcome | Answer |
//! |---|---|
//! | accepted, byte-identical retry | the success response with the version (or pool size) |
//! | `Stale { current }` | `STALE` with `current` |
//! | `Conflict` | `CONFLICT` |
//! | `UnknownAccount` | `UNKNOWN_ACCOUNT` |
//! | `DeviceNotActive` | `DEVICE_NOT_ACTIVE` |
//! | `Invalid`, `FormatRefused` | `INVALID` |
//! | `RegistrationClosed` | `REGISTRATION_CLOSED` |
//! | `QuotaExceeded` | `QUOTA_EXCEEDED` |
//! | `NetworkNotListed` | `NETWORK_NOT_LISTED` (10, amendment PS-353) |
//! | a failure of the store ([`RecordStoreError`]) | `INTERNAL` |
//! | the verification gate is full ([`RecordStoreError::VerificationsBusy`]) | no answer: the stream ends with no bytes, nothing is logged as an error (spec 4.5) |
//! | nothing stored for a fetch | `NOT_FOUND` |
//!
//! `FormatRefused` is `INVALID`: the record is in a signing-domain format below
//! the account's ratchet (ADR 0014 section 2.9), which is a signature domain
//! the node does not accept, and the answer teaches nothing more. PS-261 may
//! give it a code of its own.

use pigeon_net::directory::{DirectoryResponse, ErrorCode};

use crate::records::bundle::BundlePublishOutcome;
use crate::records::device_list::PublishOutcome;
use crate::records::identity_doc::AdmissionRefusal;
use crate::records::prekeys::PrekeyPublishOutcome;
use crate::records::{RecordPublishOutcome, RecordStoreError, Refusal};

/// The wire code of [`AdmissionRefusal::NetworkNotListed`] (a first document
/// that lists no network this node serves): `NETWORK_NOT_LISTED`, value 10,
/// decided by the technical director (ADR 0014 sections 2.2 and 2.4, amendment
/// PS-353). An earlier reader maps the unknown value to `UNSPECIFIED`.
pub const NETWORK_NOT_LISTED_CODE: ErrorCode = ErrorCode::NetworkNotListed;

/// The code of a refused first `IdentityDoc` (PS-371).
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
/// repeats the pool size and reports no rejected key (ADR 0014 section 2.6
/// rule 3).
#[must_use]
pub fn prekey_outcome(outcome: PrekeyPublishOutcome) -> DirectoryResponse {
    match outcome {
        PrekeyPublishOutcome::Stored { stored, rejected } => {
            DirectoryResponse::PublishPrekeys { stored, rejected }
        }
        PrekeyPublishOutcome::Identical { stored } => DirectoryResponse::PublishPrekeys {
            stored,
            rejected: 0,
        },
        PrekeyPublishOutcome::Stale { current } => DirectoryResponse::stale(current),
        PrekeyPublishOutcome::Refused(refusal) => DirectoryResponse::error(refusal_code(refusal)),
    }
}

/// The answer for the result of a store call: the response, `None` for a request
/// that is dropped because the verification gate is full, `INTERNAL` for any
/// other failure. A full gate is a load shed, not a fault: it is never
/// `INTERNAL` (which would log an error for every dropped request) and says
/// nothing about the record (spec 4.5, PS-397).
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
