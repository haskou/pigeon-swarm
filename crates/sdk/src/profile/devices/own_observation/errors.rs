// SPDX-License-Identifier: AGPL-3.0-only
//! The SDK errors of the own-device notice: how a failure of the store of the
//! notice records and of an observation of an own list maps to [`SdkError`]
//! (ADR 0027 sections 2.4 and 2.6). Moved out of `own_observation.rs` to keep
//! that file under the size limit; no behaviour changed.

use pigeon_crypto::{
    error::RecordError, identity_records::device_list::observation::error::ObservationError,
};
use pigeon_store::{
    database::{Database, Transaction},
    error::{OwnDeviceError, StoreError},
};

use crate::error::SdkError;

/// The SDK error for a failure of the store of the notice records: a record
/// that does not decode is an own record that does not verify (ADR 0027
/// sections 2.4 and 2.6), everything else stays a store error.
#[expect(
    clippy::wildcard_enum_match_arm,
    reason = "`StoreError` is an error enum, not a state: the malformed-record variants map by name and every other store error is kept as it is"
)]
pub(in crate::profile) fn own_store_error(error: StoreError) -> SdkError {
    match error {
        StoreError::OwnDevice(
            OwnDeviceError::ObservedSetMalformed
            | OwnDeviceError::OwnDeviceNoticesMalformed
            | OwnDeviceError::RotationMarkMalformed,
        ) => SdkError::OwnRecordInvalid(RecordError::InvalidJoinState),
        other => SdkError::Store(other),
    }
}

/// The SDK error for a failed observation of a list this device signed, or of
/// a stored anchor: local state, never a peer.
pub(super) fn own_record_error(error: ObservationError) -> SdkError {
    match error {
        ObservationError::Record(record) => SdkError::OwnRecordInvalid(record),
        ObservationError::OwnKeyNotListed => SdkError::OwnRecordInvalid(RecordError::UnknownDevice),
        ObservationError::WrongAccount => SdkError::OwnRecordInvalid(RecordError::WrongAccount),
        ObservationError::InvalidObservedSet
        | ObservationError::InvalidAnchor
        | ObservationError::UnknownNoticeKind
        | ObservationError::UnknownAnswerState
        | ObservationError::NoticeKeyMismatch
        | ObservationError::EmptyBaseline => {
            SdkError::OwnRecordInvalid(RecordError::InvalidJoinState)
        }
    }
}

/// Runs `work` in one transaction of `database` whose own errors are
/// [`SdkError`]s: a store error rolls back as it is, any other error rolls back
/// and is returned unchanged.
pub(super) fn transact_on<T>(
    database: &Database,
    work: impl FnOnce(&Transaction<'_>) -> Result<T, SdkError>,
) -> Result<T, SdkError> {
    let mut failure = None;
    let outcome = database.transaction(|transaction| match work(transaction) {
        Ok(value) => Ok(value),
        Err(SdkError::Store(error)) => Err(error),
        Err(other) => {
            failure = Some(other);
            // Any error rolls the transaction back; the real one is returned
            // below.
            Err(StoreError::OwnDevice(OwnDeviceError::ObservedSetChanged))
        }
    });
    match (outcome, failure) {
        (_, Some(error)) => Err(error),
        (Ok(value), None) => Ok(value),
        (Err(error), None) => Err(SdkError::Store(error)),
    }
}
