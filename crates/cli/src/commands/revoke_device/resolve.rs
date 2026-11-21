// SPDX-License-Identifier: AGPL-3.0-only
//! Which key `revoke-device --device <id>` names (holder SL-PS1266-HOLD item
//! 1b to 1d): one local resolution over the rows of the SDK, before any
//! request and before the question. The id alone names the device; no code
//! parses or compares a fingerprint (spec section 3.13.8 rule 4). The row
//! states are the SDK's: this module computes none.

use pigeon_sdk::{DeviceId, OwnDeviceRow, OwnDeviceState, error::SdkError};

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
        refuse_removed(own)?;
        if own.state() == OwnDeviceState::Standby {
            if own.device_id() != device {
                return Err(SdkError::OwnKeyStandby.into());
            }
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

/// The one refusal of a removed device, read from its own row: a device whose
/// own key is revoked signs and sends nothing for the account (ADR 0027
/// section 2.4). `resolve` and `publish-device-list` both call it.
///
/// # Errors
/// [`SdkError::OwnDeviceRemoved`] for a row in state `Removed`.
pub(in crate::commands) fn refuse_removed(own: &OwnDeviceRow) -> Result<(), SdkError> {
    match own.state() {
        OwnDeviceState::Removed => Err(SdkError::OwnDeviceRemoved),
        OwnDeviceState::Active | OwnDeviceState::Standby | OwnDeviceState::Revoked => Ok(()),
    }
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
