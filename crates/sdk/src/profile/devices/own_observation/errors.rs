// SPDX-License-Identifier: AGPL-3.0-only
//! The SDK errors of the own-device notice: how a failure of the store of the
//! notice records and of an observation of an own list maps to [`SdkError`]
//! (ADR 0027 sections 2.4 and 2.6).

use pigeon_crypto::{
    error::RecordError, identity_records::device_list::observation::error::ObservationError,
};
use pigeon_store::error::{OwnDeviceError, StoreError};

use crate::error::{RecordCause, SdkError, StoreCause};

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
        ) => SdkError::OwnRecordInvalid(RecordCause(RecordError::InvalidJoinState)),
        other => SdkError::Store(StoreCause(other)),
    }
}

/// The SDK error for a failed observation of a list this device signed, or of
/// a stored anchor: local state, never a peer.
pub(super) fn own_record_error(error: ObservationError) -> SdkError {
    match error {
        ObservationError::Record(record) => SdkError::OwnRecordInvalid(RecordCause(record)),
        ObservationError::OwnKeyNotListed => {
            SdkError::OwnRecordInvalid(RecordCause(RecordError::UnknownDevice))
        }
        ObservationError::WrongAccount => {
            SdkError::OwnRecordInvalid(RecordCause(RecordError::WrongAccount))
        }
        ObservationError::InvalidObservedSet
        | ObservationError::InvalidAnchor
        | ObservationError::UnknownNoticeKind
        | ObservationError::UnknownAnswerState
        | ObservationError::NoticeKeyMismatch
        | ObservationError::EmptyBaseline => {
            SdkError::OwnRecordInvalid(RecordCause(RecordError::InvalidJoinState))
        }
    }
}
