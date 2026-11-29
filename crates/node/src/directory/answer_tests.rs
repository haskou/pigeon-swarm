// SPDX-License-Identifier: AGPL-3.0-only
//! Every outcome of every record store has one wire answer (ADR 0014 section
//! 2.2). These tests list the variants; the `match` in `answer` has no
//! catch-all arm, so a new variant does not compile until it is mapped, and
//! these tables are then the place to say to what.

use pigeon_crypto::error::{DirectoryError, RecordError};
use pigeon_proto::directory::DirectoryEncodingError;
use pigeon_proto::directory::{DirectoryResponse, ErrorCode};

use super::answer::{
    NETWORK_NOT_LISTED_CODE, admission_code, bundle_outcome, device_list_outcome, prekey_outcome,
    record_outcome, store_failure,
};
use crate::records::bundle::BundlePublishOutcome;
use crate::records::device_list::PublishOutcome;
use crate::records::identity_doc::AdmissionRefusal;
use crate::records::prekeys::PrekeyPublishOutcome;
use crate::records::{RecordPublishOutcome, RecordStoreError, Refusal};

fn error(code: ErrorCode) -> DirectoryResponse {
    DirectoryResponse::error(code)
}

fn refused() -> [(Refusal, ErrorCode); 4] {
    [
        (Refusal::UnknownAccount, ErrorCode::UnknownAccount),
        (Refusal::DeviceNotActive, ErrorCode::DeviceNotActive),
        (
            Refusal::Invalid(DirectoryError::Encoding(DirectoryEncodingError::Malformed)),
            ErrorCode::Invalid,
        ),
        (
            Refusal::of(DirectoryError::DeviceNotActive),
            ErrorCode::DeviceNotActive,
        ),
    ]
}

#[test]
fn an_identity_doc_or_profile_outcome_has_its_answer() {
    let table = [
        (
            RecordPublishOutcome::Accepted { version: 3 },
            DirectoryResponse::PublishRecord { version: 3 },
        ),
        (
            RecordPublishOutcome::Identical { version: 3 },
            DirectoryResponse::PublishRecord { version: 3 },
        ),
        (
            RecordPublishOutcome::Stale { current: 9 },
            DirectoryResponse::stale(9),
        ),
        (
            RecordPublishOutcome::FormatRefused,
            error(ErrorCode::Invalid),
        ),
        (
            RecordPublishOutcome::Invalid(RecordError::InvalidKey),
            error(ErrorCode::Invalid),
        ),
        (
            RecordPublishOutcome::UnknownAccount,
            error(ErrorCode::UnknownAccount),
        ),
        (
            RecordPublishOutcome::Refused(AdmissionRefusal::RegistrationClosed),
            error(ErrorCode::RegistrationClosed),
        ),
        (
            RecordPublishOutcome::Refused(AdmissionRefusal::QuotaExceeded),
            error(ErrorCode::QuotaExceeded),
        ),
        (
            RecordPublishOutcome::Refused(AdmissionRefusal::NetworkNotListed),
            error(NETWORK_NOT_LISTED_CODE),
        ),
    ];
    for (outcome, answer) in table {
        assert_eq!(record_outcome(outcome), answer, "{outcome:?}");
    }
}

#[test]
fn a_device_list_outcome_has_its_answer() {
    let table = [
        (
            PublishOutcome::Accepted { version: 3 },
            DirectoryResponse::PublishRecord { version: 3 },
        ),
        (
            PublishOutcome::Identical { version: 3 },
            DirectoryResponse::PublishRecord { version: 3 },
        ),
        (
            PublishOutcome::Stale { current: 9 },
            DirectoryResponse::stale(9),
        ),
        (PublishOutcome::Conflict, error(ErrorCode::Conflict)),
        (PublishOutcome::FormatRefused, error(ErrorCode::Invalid)),
        (
            PublishOutcome::Invalid(RecordError::InvalidSignature),
            error(ErrorCode::Invalid),
        ),
        (
            PublishOutcome::UnknownAccount,
            error(ErrorCode::UnknownAccount),
        ),
    ];
    for (outcome, answer) in table {
        assert_eq!(device_list_outcome(outcome), answer, "{outcome:?}");
    }
}

#[test]
fn a_bundle_outcome_has_its_answer() {
    assert_eq!(
        bundle_outcome(BundlePublishOutcome::Accepted { version: 4 }),
        DirectoryResponse::PublishBundle { version: 4 }
    );
    assert_eq!(
        bundle_outcome(BundlePublishOutcome::Identical { version: 4 }),
        DirectoryResponse::PublishBundle { version: 4 }
    );
    assert_eq!(
        bundle_outcome(BundlePublishOutcome::Stale { current: 8 }),
        DirectoryResponse::stale(8)
    );
    for (refusal, code) in refused() {
        assert_eq!(
            bundle_outcome(BundlePublishOutcome::Refused(refusal)),
            error(code),
            "{refusal:?}"
        );
    }
}

#[test]
fn a_prekey_outcome_has_its_answer() {
    assert_eq!(
        prekey_outcome(PrekeyPublishOutcome::Stored {
            stored: 90,
            rejected: 10
        }),
        DirectoryResponse::PublishPrekeys {
            stored: 90,
            rejected: 10
        }
    );
    assert_eq!(
        prekey_outcome(PrekeyPublishOutcome::Identical {
            stored: 90,
            rejected: 7
        }),
        DirectoryResponse::PublishPrekeys {
            stored: 90,
            rejected: 7
        }
    );
    assert_eq!(
        prekey_outcome(PrekeyPublishOutcome::Stale { current: 5 }),
        DirectoryResponse::stale(5)
    );
    for (refusal, code) in refused() {
        assert_eq!(
            prekey_outcome(PrekeyPublishOutcome::Refused(refusal)),
            error(code),
            "{refusal:?}"
        );
    }
}

#[test]
fn the_admission_refusals_of_ps_371_have_their_codes() {
    assert_eq!(
        admission_code(AdmissionRefusal::RegistrationClosed),
        ErrorCode::RegistrationClosed
    );
    assert_eq!(
        admission_code(AdmissionRefusal::QuotaExceeded),
        ErrorCode::QuotaExceeded
    );
    assert_eq!(
        admission_code(AdmissionRefusal::NetworkNotListed),
        NETWORK_NOT_LISTED_CODE
    );
}

#[test]
fn the_code_of_a_network_that_is_not_listed_is_its_own_value_10() {
    assert_eq!(NETWORK_NOT_LISTED_CODE, ErrorCode::NetworkNotListed);
    assert_eq!(i32::from(NETWORK_NOT_LISTED_CODE), 10);
    // Not mistaken for a code that means something else: a client that sees it
    // does not read "closed", "full" or "invalid".
    for other in [
        ErrorCode::RegistrationClosed,
        ErrorCode::QuotaExceeded,
        ErrorCode::Invalid,
    ] {
        assert_ne!(NETWORK_NOT_LISTED_CODE, other);
    }
}

#[test]
fn a_failing_store_is_internal() {
    for failure in [
        RecordStoreError::CorruptRecord,
        RecordStoreError::InconsistentRow,
        RecordStoreError::ImpossibleVerdict,
    ] {
        assert_eq!(store_failure(&failure), error(ErrorCode::Internal));
    }
}
