// SPDX-License-Identifier: AGPL-3.0-only
//! The baselines of the observation (ADR 0027 section 2.6): the first observed
//! set, anchor and transition of a profile that a recovery or a linking made,
//! each committed with its rotation mark in one transaction.

use pigeon_crypto::{
    account::AccountId,
    device_auth::DeviceAuthPublicKey,
    identity_records::device_list::{
        VerifiedDeviceList, observation::transition::ObservedTransition,
    },
};
use pigeon_store::{
    database::{Database, Transaction},
    own_device_notices, rotation_mark,
};

use super::{own_record_error, own_store_error, unix_seconds_now};
use crate::{error::SdkError, profile::Profile};

impl Profile {
    /// Writes the baseline of a recovered profile in `transaction` (ADR 0027
    /// section 2.6): the last list the recovery kept, joined with nothing
    /// else, with L and T from it. Nothing is written when the profile has an
    /// anchor already.
    pub(in crate::profile) fn write_recovery_baseline(
        &self,
        transaction: &Transaction<'_>,
        account_id: &AccountId,
        kept: &VerifiedDeviceList,
    ) -> Result<Option<ObservedTransition>, SdkError> {
        let anchor = own_device_notices::load_own_anchor_in(transaction, account_id)
            .map_err(own_store_error)?;
        if anchor.is_some() {
            return Ok(None);
        }
        let own_key = self.device.auth_key().public_key()?;
        let transition = ObservedTransition::recovery(kept, &own_key).map_err(own_record_error)?;
        own_device_notices::commit_in(transaction, &transition, unix_seconds_now())
            .map_err(own_store_error)?;
        // Every commit of a transition joins the rotation mark (ADR 0027
        // section 2.8 point 1); a baseline revokes nothing new, so this joins
        // nothing today and stays right if that changes.
        rotation_mark::join_in(transaction, &transition).map_err(own_store_error)?;
        Ok(Some(transition))
    }
}

/// The baseline of a newly linked device, written into the staging database
/// of its activation (ADR 0027 section 2.6; ADR 0025 section 2.8.5): the
/// provisioning list as the first observed set and the activation list
/// observed with the new key as the exempt listing, with L and T from them.
///
/// # Errors
/// [`SdkError::OwnRecordInvalid`] when the lists do not make a baseline (the
/// activation list does not list `own_key`, the lists belong to two accounts);
/// [`SdkError::Store`].
pub(crate) fn write_activation_baseline(
    database: &Database,
    provisioning: &VerifiedDeviceList,
    activation: &VerifiedDeviceList,
    own_key: &DeviceAuthPublicKey,
) -> Result<(), SdkError> {
    let transition = ObservedTransition::activation(provisioning, activation, own_key)
        .map_err(own_record_error)?;
    // The rotation mark is joined in the transaction of the baseline, as for
    // every commit of a transition (ADR 0027 section 2.8 point 1; review
    // SL-PS804 L5): a revocation the activation list carries that the
    // provisioning list did not starts the rotation of the new device.
    database
        .transaction(|transaction| {
            own_device_notices::commit_in(transaction, &transition, unix_seconds_now())?;
            rotation_mark::join_in(transaction, &transition)
        })
        .map_err(own_store_error)?;
    Ok(())
}
