// SPDX-License-Identifier: AGPL-3.0-only
//! The baselines of the observation (ADR 0027 section 2.6): the first observed
//! set, anchor and transition of a profile that a recovery or a linking made,
//! each committed with its rotation mark in one transaction.

use pigeon_core::outbox::settings::OutboxSettings;
use pigeon_crypto::{
    account::AccountId,
    device_auth::DeviceAuthPublicKey,
    identity_records::device_list::{
        VerifiedDeviceList, observation::transition::ObservedTransition,
    },
};
use pigeon_platform::clock::Clock;
use pigeon_store::{
    database::{Database, Transaction},
    own_device_notices,
};

use super::{
    own_record_error, own_store_error,
    rotation_join::{ScheduleInputs, commit_transition},
};
use crate::{
    error::SdkError,
    profile::{
        Profile,
        devices::rotation_schedule::{CoreRotationDelay, DelayDraw},
        transaction::transact_on,
    },
};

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
        let (_, anchor) = own_device_notices::load_observation_in(transaction, account_id)
            .map_err(own_store_error)?;
        if anchor.is_some() {
            return Ok(None);
        }
        let own_key = self.signer.public_key()?;
        let transition = ObservedTransition::recovery(kept, &own_key).map_err(own_record_error)?;
        // Every commit of a transition joins the rotation schedule (ADR 0027
        // section 2.8 point 1); a baseline revokes nothing new, so this joins
        // nothing today and stays right if that changes.
        self.commit_transition_in(transaction, &transition)?;
        Ok(Some(transition))
    }
}

/// The two lists of a linking that its activation baseline is made from.
#[derive(Clone, Copy)]
pub(crate) struct ActivationLists<'a> {
    /// The list the existing device provisioned: the first observed set.
    pub(crate) provisioning: &'a VerifiedDeviceList,
    /// The list that adds the new device's key: the exempt listing.
    pub(crate) activation: &'a VerifiedDeviceList,
}

/// The baseline of a newly linked device, written into the staging database of
/// its activation (ADR 0027 section 2.6; ADR 0025 section 2.8.5): the
/// provisioning list as the first observed set, the activation list with the
/// new key as the exempt listing, and the rotation schedule in the same
/// transaction, with the delays drawn by `draw` and stamped by `clock`. Errors:
/// `OwnRecordInvalid` (no baseline), `Store`, `Crypto`.
pub(crate) fn write_activation_baseline(
    database: &Database,
    lists: &ActivationLists<'_>,
    own_key: &DeviceAuthPublicKey,
    draw: &dyn DelayDraw,
    clock: &dyn Clock,
) -> Result<(), SdkError> {
    let schedule = ScheduleInputs {
        database,
        clock,
        delay: CoreRotationDelay::default(),
        outbox: OutboxSettings::default(),
    };
    write_activation_baseline_with(database, lists, own_key, &schedule, draw)
}

/// As [`write_activation_baseline`], with the schedule inputs and the draw
/// given: the form the tests drive with a scripted draw.
pub(super) fn write_activation_baseline_with(
    database: &Database,
    lists: &ActivationLists<'_>,
    own_key: &DeviceAuthPublicKey,
    schedule: &ScheduleInputs<'_>,
    draw: &dyn DelayDraw,
) -> Result<(), SdkError> {
    let transition = ObservedTransition::activation(lists.provisioning, lists.activation, own_key)
        .map_err(own_record_error)?;
    // The rotation schedule is written in the transaction of the baseline, as
    // for every commit of a transition (ADR 0027 section 2.8 point 1): a
    // revocation the activation list carries that the provisioning list did not
    // starts the rotation of the new device.
    transact_on(database, |transaction| {
        commit_transition(transaction, &transition, schedule, draw).map(drop)
    })
}
