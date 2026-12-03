// SPDX-License-Identifier: AGPL-3.0-only
//! The check of a gated keep's carrier (ADR 0027 section 2.3): the intended
//! change its signer recorded must be one the keep's operation may make, before
//! `ObservedTransition::observe_kept` applies it.

use pigeon_crypto::{
    device_auth::DeviceAuthPublicKey, error::RecordError,
    identity_records::device_list::observation::intended::IntendedDeviceList,
};
use pigeon_store::offered_keys::OfferedKeys;

use super::Keep;
use crate::error::{RecordCause, SdkError};

/// Checks that `signed` records only a change this keep's operation may intend
/// (ADR 0027 section 2.3): the listing of the key it offers (A9 only), the
/// revocation a confirmed revocation stands for (revocation keep only) and that
/// of keys recorded as offered (the failure rule). A revocation keep must
/// record its own key's revocation. Anything else is a local signing error.
pub(super) fn check_intended_change(
    keep: &Keep<'_>,
    offered_before: Option<&OfferedKeys>,
    own_key: &DeviceAuthPublicKey,
    signed: &IntendedDeviceList,
) -> Result<(), SdkError> {
    if signed.intended_listing().as_ref() != keep.offered() {
        return Err(SdkError::OwnRecordInvalid(RecordCause(
            RecordError::UnknownDevice,
        )));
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
        Err(SdkError::OwnRecordInvalid(RecordCause(
            RecordError::UnknownDevice,
        )))
    }
}
