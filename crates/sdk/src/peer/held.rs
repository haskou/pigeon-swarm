// SPDX-License-Identifier: AGPL-3.0-only
//! The `SdkError` adapters of the version floor of a served record against the
//! one a caller holds ([`verify_identity_doc`], [`verify_device_list`]).
//!
//! The rule is `pigeon_core::held_record` (ADR 0014 section 2.9 for an
//! `IdentityDoc`; spec section 3.1 and ADR 0011 section 2.6 for a `DeviceList`):
//! its module documentation holds the floor, who may call it and the order of
//! its checks. This module calls it and maps its [`FloorError`] to
//! [`SdkError`]: a refusal of the verifier is [`SdkError::PeerRecord`], and two
//! records signed for one version are [`SdkError::PeerEquivocation`], with the
//! kind of the record that the core error leaves out.

use pigeon_core::held_record::{self, FloorError, HeldDeviceList, HeldIdentityDoc};
use pigeon_crypto::{
    account::AccountId,
    identity_pq::IdentityPqPublicKey,
    identity_records::{
        AccountKeys, device_list::VerifiedDeviceList, identity_doc::VerifiedIdentityDoc,
    },
};
use pigeon_proto::directory::RecordKind;

use crate::error::{RecordCause, SdkError};

/// Verifies a served `IdentityDoc` against the one held, if any.
pub(crate) fn verify_identity_doc(
    bytes: &[u8],
    account_id: &AccountId,
    pinned_pq: Option<&IdentityPqPublicKey>,
    held: Option<HeldIdentityDoc<'_>>,
) -> Result<VerifiedIdentityDoc, SdkError> {
    held_record::verify_identity_doc(bytes, account_id, pinned_pq, held)
        .map_err(|error| sdk_error(error, RecordKind::IdentityDoc))
}

/// Verifies a served `DeviceList` against the one held, if any.
pub(crate) fn verify_device_list(
    bytes: &[u8],
    keys: &AccountKeys,
    held: Option<HeldDeviceList<'_>>,
) -> Result<VerifiedDeviceList, SdkError> {
    held_record::verify_device_list(bytes, keys, held)
        .map_err(|error| sdk_error(error, RecordKind::DeviceList))
}

/// The error of the floor as the SDK reports it; `kind` is the record the
/// caller verified.
fn sdk_error(error: FloorError, kind: RecordKind) -> SdkError {
    match error {
        FloorError::Record(record) => SdkError::PeerRecord(RecordCause(record)),
        FloorError::Equivocation => SdkError::PeerEquivocation {
            kind: crate::identifiers::RecordKind::from_proto(kind),
        },
    }
}
