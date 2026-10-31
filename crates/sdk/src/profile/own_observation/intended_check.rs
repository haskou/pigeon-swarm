// SPDX-License-Identifier: AGPL-3.0-only
//! The check of a gated keep's carrier (ADR 0027 section 2.3, card PS-829):
//! the intended change its signer recorded must be one the keep's operation
//! may make, before `ObservedTransition::observe_kept` applies it.

use pigeon_crypto::{
    device_auth::DeviceAuthPublicKey, error::RecordError,
    identity_records::device_list::observation::intended::IntendedDeviceList,
};
use pigeon_store::offered_keys::OfferedKeys;

use super::Keep;
use crate::error::SdkError;

/// Checks that `signed` records only a change this keep's operation may
/// intend (ADR 0027 section 2.3): the listing of the key it offers (A9 only)
/// and the revocation of keys recorded as offered before it (the failure
/// rule). Anything else is a local signing error, refused before the
/// observation.
pub(super) fn check_intended_change(
    keep: &Keep<'_>,
    offered_before: Option<&OfferedKeys>,
    signed: &IntendedDeviceList,
) -> Result<(), SdkError> {
    if signed.intended_listing().as_ref() != keep.offered() {
        return Err(SdkError::OwnRecordInvalid(RecordError::UnknownDevice));
    }
    let was_offered = |key: &DeviceAuthPublicKey| {
        offered_before.is_some_and(|held| held.keys().any(|offered| offered == key))
    };
    if !signed.intended_revocations().iter().all(was_offered) {
        return Err(SdkError::OwnRecordInvalid(RecordError::UnknownDevice));
    }
    Ok(())
}
