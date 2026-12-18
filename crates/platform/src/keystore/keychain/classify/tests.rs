// SPDX-License-Identifier: AGPL-3.0-only
//! Every row of the Keychain error table, per method, and the sweep of the statuses it does not
//! list.

use super::*;
use crate::keystore::KeyLossReason;

const LOCKED: FactorSourceError = STORE_LOCKED;
const DENIED: FactorSourceError = PERMISSION_DENIED;
const UNAVAILABLE: FactorSourceError = SERVICE_UNAVAILABLE;
const OTHER: FactorSourceError = UNCLASSIFIED;
const FAULT: FactorSourceError = ADAPTER_FAULT;

/// Every status the table names.
const LISTED: [i32; 8] = [
    ITEM_NOT_FOUND,
    DUPLICATE_ITEM,
    INTERACTION_NOT_ALLOWED,
    AUTH_FAILED,
    NO_ACCESS_FOR_ITEM,
    NO_SUCH_KEYCHAIN,
    INVALID_KEYCHAIN,
    MISSING_ENTITLEMENT,
];

const METHODS: [Method; 6] = [
    Method::Prepare,
    Method::Create,
    Method::Read(LockState::Locked),
    Method::Read(LockState::Unlocked),
    Method::Remove(LockState::Locked),
    Method::Remove(LockState::Unlocked),
];

fn status(code: i32) -> CallFailure {
    CallFailure::Status(code)
}

#[test]
fn the_named_status_codes_are_the_ones_of_the_security_framework() {
    assert_eq!(
        LISTED,
        [
            -25300, -25299, -25308, -25293, -25243, -25294, -25295, -34018
        ]
    );
}

#[test]
fn every_row_of_the_macos_table_has_its_class() {
    use LockState::{Locked, Unlocked};
    use Method::{Create, Prepare, Read, Remove};
    // Columns: the listed statuses in the order of `LISTED`.
    let rows: [(Method, [FactorSourceError; 8]); 6] = [
        (
            Prepare,
            [
                OTHER,
                OTHER,
                LOCKED,
                OTHER,
                OTHER,
                UNAVAILABLE,
                OTHER,
                FAULT,
            ],
        ),
        (
            Create,
            [OTHER, OTHER, LOCKED, DENIED, DENIED, OTHER, OTHER, FAULT],
        ),
        (
            Read(Locked),
            [OTHER, OTHER, LOCKED, OTHER, OTHER, OTHER, OTHER, FAULT],
        ),
        (
            Read(Unlocked),
            [OTHER, OTHER, DENIED, OTHER, OTHER, OTHER, OTHER, FAULT],
        ),
        (
            Remove(Locked),
            [OTHER, OTHER, LOCKED, LOCKED, LOCKED, OTHER, OTHER, FAULT],
        ),
        (
            Remove(Unlocked),
            [OTHER, OTHER, DENIED, DENIED, DENIED, OTHER, OTHER, FAULT],
        ),
    ];
    for (method, answers) in rows {
        for (code, answer) in LISTED.into_iter().zip(answers) {
            assert_eq!(
                store_error_of(status(code), method),
                answer,
                "{method:?} {code}"
            );
        }
        assert_eq!(
            store_error_of(CallFailure::Bound, method),
            SERVICE_INTERRUPTED,
            "{method:?}"
        );
        assert_eq!(store_error_of(CallFailure::NoWorker, method), OTHER);
        assert_eq!(store_error_of(CallFailure::Malformed, method), OTHER);
        let lost = FactorSourceError::KeyLost(KeyLossReason::KeyMissing);
        assert_eq!(store_error_of(CallFailure::Answered(lost), method), lost);
    }
}

#[test]
fn every_row_of_available_has_its_class() {
    let state = |unlocked, readable, writable| Probe::State {
        unlocked,
        readable,
        writable,
    };
    let temporary = Availability::Temporary;
    let rows = [
        (Probe::NoFile, Availability::Absent),
        (state(true, true, true), Availability::Present),
        (
            state(false, true, true),
            temporary(TemporaryReason::StoreLocked),
        ),
        (
            state(false, false, false),
            temporary(TemporaryReason::StoreLocked),
        ),
        (
            state(true, false, true),
            temporary(TemporaryReason::Unclassified),
        ),
        (
            state(true, true, false),
            temporary(TemporaryReason::Unclassified),
        ),
        (Probe::NoHome, temporary(TemporaryReason::Unclassified)),
        (
            Probe::NotARegularFile,
            temporary(TemporaryReason::Unclassified),
        ),
        (Probe::FileError, temporary(TemporaryReason::Unclassified)),
        (
            Probe::Failed(status(NO_SUCH_KEYCHAIN)),
            temporary(TemporaryReason::Unclassified),
        ),
        (
            Probe::Failed(status(INVALID_KEYCHAIN)),
            temporary(TemporaryReason::Unclassified),
        ),
        (
            Probe::Failed(status(MISSING_ENTITLEMENT)),
            temporary(TemporaryReason::AdapterFault),
        ),
        (
            Probe::Failed(CallFailure::Bound),
            temporary(TemporaryReason::ServiceInterrupted),
        ),
        (
            Probe::Failed(CallFailure::Answered(FactorSourceError::KeyLost(
                KeyLossReason::KeyMissing,
            ))),
            temporary(TemporaryReason::Unclassified),
        ),
    ];
    for (probe, answer) in rows {
        assert_eq!(availability_of(probe), answer, "{probe:?}");
    }
}

/// Every status outside the table, swept over the range the Security framework and Core
/// Foundation use and the ends of `i32`: unclassified in every method, never key loss, and never
/// `Absent` in `available`.
#[test]
fn an_unknown_status_is_temporary_never_key_loss() {
    let unknown = (-70_000..=70_000)
        .chain([i32::MIN, i32::MIN + 1, i32::MAX])
        .filter(|code| !LISTED.contains(code));
    for code in unknown {
        for method in METHODS {
            assert_eq!(
                store_error_of(status(code), method),
                OTHER,
                "{method:?} {code}"
            );
        }
        assert_eq!(
            availability_of(Probe::Failed(status(code))),
            Availability::Temporary(TemporaryReason::Unclassified),
            "{code}"
        );
    }
    for code in LISTED {
        for method in METHODS {
            assert!(
                matches!(
                    store_error_of(status(code), method),
                    FactorSourceError::Temporary(_)
                ),
                "{method:?} {code}"
            );
        }
        assert_ne!(
            availability_of(Probe::Failed(status(code))),
            Availability::Absent
        );
    }
}

#[test]
fn only_an_answered_key_loss_is_a_key_loss_of_the_window() {
    use crate::keystore::t1_verdicts::WindowFailure as _;

    for reason in [KeyLossReason::KeyMissing, KeyLossReason::KeyRejected] {
        assert!(CallFailure::Answered(FactorSourceError::KeyLost(reason)).is_key_loss());
    }
    let others = [
        CallFailure::Answered(OTHER),
        CallFailure::Answered(LOCKED),
        CallFailure::Status(ITEM_NOT_FOUND),
        CallFailure::Malformed,
        CallFailure::Bound,
        CallFailure::NoWorker,
    ];
    for failure in others {
        assert!(!failure.is_key_loss(), "{failure:?}");
    }
}
