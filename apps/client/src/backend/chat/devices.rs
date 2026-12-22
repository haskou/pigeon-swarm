// SPDX-License-Identifier: AGPL-3.0-only
//! The call of the chat port that lists the devices of the own account.
//!
//! One call of the account library: the library decides the state of each
//! row and whether it is this device, and the client keeps none of it. A row
//! leaves here as the text of its fingerprint and its state; the key of the
//! device is dropped on the way and never shown.

use pigeon_sdk::error::SdkError;
use pigeon_sdk::{HandleError, OwnDeviceRow, OwnDeviceState};

use super::session::SharedState;
use crate::port::devices::{DeviceFingerprintText, DeviceRow, DeviceState, DevicesFault};

/// Why the devices were not read.
pub(super) const fn devices_fault(error: &HandleError) -> DevicesFault {
    match error {
        HandleError::Closed | HandleError::ActorPanicked => DevicesFault::Closed,
        HandleError::Sdk(SdkError::Store(_)) => DevicesFault::Store,
        _ => DevicesFault::Unclassified,
    }
}

/// The state of the port that stands for the state `state` of the library.
pub(super) const fn state_of(state: OwnDeviceState) -> DeviceState {
    match state {
        OwnDeviceState::Active => DeviceState::Active,
        OwnDeviceState::Standby => DeviceState::Standby,
        OwnDeviceState::Revoked => DeviceState::Revoked,
        OwnDeviceState::Removed => DeviceState::Removed,
    }
}

/// The row of the port for `row`: the fingerprint text, the state and whether
/// the key is the key of this device.
fn row_of(row: &OwnDeviceRow) -> DeviceRow {
    DeviceRow {
        fingerprint: DeviceFingerprintText::new(row.fingerprint().to_string()),
        state: state_of(row.state()),
        this_device: row.is_this_device(),
    }
}

/// The port call `own_devices`.
pub(super) async fn own_devices(shared: &SharedState) -> Result<Vec<DeviceRow>, DevicesFault> {
    let handle = {
        let state = shared.borrow();
        let session = state.session.as_ref().ok_or(DevicesFault::Closed)?;
        session.handle.clone()
    };
    let rows = handle
        .own_devices()
        .await
        .map_err(|error| devices_fault(&error))?;
    Ok(rows.iter().map(row_of).collect())
}

#[cfg(test)]
mod tests;
