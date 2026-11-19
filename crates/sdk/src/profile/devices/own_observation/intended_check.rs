// SPDX-License-Identifier: AGPL-3.0-only
//! The check of a gated keep's carrier (ADR 0027 section 2.3, cards PS-829 and
//! PS-025): the intended change its signer recorded must be one the keep's
//! operation may make, before `ObservedTransition::observe_kept` applies it.

use pigeon_crypto::{
    device_auth::DeviceAuthPublicKey, error::RecordError,
    identity_records::device_list::observation::intended::IntendedDeviceList,
};
use pigeon_store::offered_keys::OfferedKeys;

use super::Keep;
use crate::error::SdkError;

/// Checks that `signed` records only a change this keep's operation may
/// intend (ADR 0027 section 2.3): the listing of the key it offers (A9 only),
/// the revocation of the key a confirmed revocation stands for (the
/// revocation keep only) and the revocation of keys recorded as offered before
/// it (the failure rule). A revocation keep also needs the revocation of its
/// own key to be recorded: a signer that skipped it would leave the keep
/// without the change the operation was confirmed for. `own_key` is the device
/// key of this profile, which a removal of this device revokes. Anything else
/// is a local signing error, refused before the observation.
pub(super) fn check_intended_change(
    keep: &Keep<'_>,
    (offered_before, own_key): (Option<&OfferedKeys>, &DeviceAuthPublicKey),
    signed: &IntendedDeviceList,
) -> Result<(), SdkError> {
    if signed.intended_listing().as_ref() != keep.offered() {
        return Err(SdkError::OwnRecordInvalid(RecordError::UnknownDevice));
    }
    let revoked_by_the_user = match keep {
        Keep::Revoking(witness, _) => Some(witness.key(own_key)),
        Keep::Plain(_)
        | Keep::Joined(_)
        | Keep::Creation(_)
        | Keep::Offering(..)
        | Keep::RecoveryFirst(_) => None,
    };
    let was_offered = |key: &DeviceAuthPublicKey| {
        offered_before.is_some_and(|held| held.keys().any(|offered| offered == key))
    };
    let recorded = signed.intended_revocations();
    let only_known_keys = recorded
        .iter()
        .all(|key| was_offered(key) || Some(key) == revoked_by_the_user);
    let records_the_users = revoked_by_the_user.is_none_or(|key| recorded.contains(key));
    if only_known_keys && records_the_users {
        Ok(())
    } else {
        Err(SdkError::OwnRecordInvalid(RecordError::UnknownDevice))
    }
}
