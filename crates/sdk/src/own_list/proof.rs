// SPDX-License-Identifier: AGPL-3.0-only
//! The one rule that decides whether a refusal that asks for a merge is
//! believed (card PS-816, H6).
//!
//! The node's `current` on a `STALE` is not signed, and a `CONFLICT` carries
//! nothing, so neither is believed further than a verified list that a node
//! serves shows. An honest node that refuses holds a version at or above the
//! one just sent, so a list that explains nothing ends the publication: a
//! second signature over the same join would only burn a version.

use pigeon_core::own_list::VerifiedOwnList;
use pigeon_crypto::identity_records::device_list::DeviceSet;

use super::OwnListError;

/// `STALE` (ADR 0014 section 2.9): the served list is above the floor the
/// refused signature was made over, and the version the refusal reported is
/// not above the served list.
///
/// # Errors
/// [`OwnListError::StaleNotConfirmed`] when either fails.
pub(super) fn stale(
    served: &VerifiedOwnList,
    floor_of_signature: u64,
    reported: Option<u64>,
) -> Result<(), OwnListError> {
    let beyond_served = reported.is_some_and(|current| current > served.version());
    if beyond_served || served.version() <= floor_of_signature {
        return Err(OwnListError::StaleNotConfirmed);
    }
    Ok(())
}

/// `CONFLICT` (ADR 0025, the rule of the list that is not explained): the
/// served list is newer than the served list the round was built from and the
/// join of the devices the round signed with it changes. A node that
/// answers `CONFLICT` and serves nothing newer, or nothing new, holds a
/// revocation this device has not received, and signing the same join again
/// cannot satisfy it.
///
/// # Errors
/// [`OwnListError::ConflictNotResolved`] when either fails.
pub(super) fn conflict(
    served: &VerifiedOwnList,
    built_from: &VerifiedOwnList,
    signed_devices: &DeviceSet,
) -> Result<(), OwnListError> {
    let newer = served.version() > built_from.version();
    let changes = signed_devices
        .merge(served.devices())
        .is_ok_and(|joined| joined != *signed_devices);
    if newer && changes {
        Ok(())
    } else {
        Err(OwnListError::ConflictNotResolved)
    }
}
