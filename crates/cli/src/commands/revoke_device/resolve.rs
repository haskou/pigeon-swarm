// SPDX-License-Identifier: AGPL-3.0-only
//! Which key `revoke-device --device <id>` names (spec section 3.13.8): one
//! local resolution over the rows of the SDK, before any
//! request and before the question. The id alone names the device; no code
//! parses or compares a fingerprint (spec section 3.13.8 rule 4). The row
//! states are the SDK's: this module computes none, and what a standby or
//! removed device may revoke is the SDK's one rule
//! ([`pigeon_sdk::refuse_signing_unless_allowed`]).

use pigeon_sdk::{
    DeviceId, OwnDeviceRow, OwnDeviceState, error::SdkError, refuse_signing_unless_allowed,
};

use crate::commands::CommandError;

/// The key a revocation names, and what the question shows around it.
#[derive(Debug)]
pub(in crate::commands) struct Target<'rows> {
    /// The row of the key to revoke. The key of this row, never the id, goes
    /// to the SDK.
    pub(in crate::commands) row: &'rows OwnDeviceRow,
    /// The other live keys of the id, which take it after this revocation.
    pub(in crate::commands) standby: Vec<&'rows OwnDeviceRow>,
    /// Whether no device other than this one is active: a revocation of this
    /// device then leaves the account without a device.
    pub(in crate::commands) no_other_active: bool,
}

/// The target of `device` among `rows`: the key in state `active` under the id,
/// or, on a standby device, its own key named by its own id.
///
/// # Errors
/// [`SdkError::OwnDeviceRemoved`] for a removed device (every id);
/// [`SdkError::OwnKeyStandby`] for a standby device and an id that is not its
/// own; [`CommandError::NoActiveDevice`] for an id with no active key.
pub(in crate::commands) fn resolve(
    rows: &[OwnDeviceRow],
    device: DeviceId,
) -> Result<Target<'_>, CommandError> {
    let own = rows.iter().find(|row| row.is_this_device());
    if let Some(own) = own {
        refuse_for_own_row(own, Some(device))?;
        // The rule let a standby device through only for its own id: that id
        // names its own key, not the active key another device holds under it.
        if own.state() == OwnDeviceState::Standby {
            return Ok(target(rows, own, Vec::new()));
        }
    }
    let row = rows
        .iter()
        .find(|row| row.device_id() == device && row.state() == OwnDeviceState::Active)
        .ok_or(CommandError::NoActiveDevice {
            device: device.get(),
        })?;
    let standby = rows
        .iter()
        .filter(|other| other.device_id() == device && other.state() == OwnDeviceState::Standby)
        .collect();
    Ok(target(rows, row, standby))
}

/// The refusal of the SDK for what the device of `own` may sign, with no rule
/// of its own: `revoke-device` passes the id it names, `publish-device-list`
/// `None` ([`refuse_signing_unless_allowed`]). Both call it, before any
/// password is read.
///
/// # Errors
/// [`SdkError::OwnDeviceRemoved`] and [`SdkError::OwnKeyStandby`].
pub(in crate::commands) fn refuse_for_own_row(
    own: &OwnDeviceRow,
    revoking: Option<DeviceId>,
) -> Result<(), SdkError> {
    refuse_signing_unless_allowed(own.state(), own.device_id(), revoking)
}

fn target<'rows>(
    rows: &'rows [OwnDeviceRow],
    row: &'rows OwnDeviceRow,
    standby: Vec<&'rows OwnDeviceRow>,
) -> Target<'rows> {
    Target {
        row,
        standby,
        no_other_active: !rows
            .iter()
            .any(|other| !other.is_this_device() && other.state() == OwnDeviceState::Active),
    }
}
