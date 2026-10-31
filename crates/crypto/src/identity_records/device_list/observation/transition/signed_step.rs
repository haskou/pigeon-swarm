// SPDX-License-Identifier: AGPL-3.0-only
//! The observation step over a list whose signatures need no check here (ADR
//! 0027 section 2.2 step 3): a list the path already verified
//! ([`ObservedTransition::observe_verified`], with no intended change), or the
//! list a gated operation just signed with the change its signer recorded
//! ([`ObservedTransition::observe_kept`], card PS-829).

use super::super::super::DeviceSet;
use super::super::anchor::OwnDeviceAnchor;
use super::super::error::ObservationError;
use super::super::intended::IntendedChange;
use super::super::observed_set::ObservedSet;
use super::super::step::Step;
use super::{ObservedTransition, validated};
use crate::account::AccountId;

/// The step over the list of `account_id` with `devices` at `version`,
/// against `observed` and `anchor`, with the `exempt` change.
pub(super) fn observe_signed(
    (account_id, devices, version): (&AccountId, &DeviceSet, u64),
    observed: &ObservedSet,
    anchor: &OwnDeviceAnchor,
    exempt: &IntendedChange,
) -> Result<ObservedTransition, ObservationError> {
    if observed.account_id() != account_id {
        return Err(ObservationError::WrongAccount);
    }
    let received = validated(&devices.entries())?;
    anchor.check_against(observed)?;
    let step = Step {
        observed,
        anchor,
        exempt,
        version,
    };
    let outcome = step.run(&received, || Ok(()))?;
    Ok(ObservedTransition::of(observed, anchor, outcome, version))
}
