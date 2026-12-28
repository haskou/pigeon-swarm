// SPDX-License-Identifier: AGPL-3.0-only
//! The call of the chat port that lists the devices of the own account.
//!
//! One call of the account library: the library decides the state of each
//! row and whether it is this device, and the client keeps none of it. A row
//! leaves here as the text of its fingerprint and its state; the key of the
//! device is dropped on the way and never shown.
//!
//! With the rows goes why the removal of a device is not finished, and the tick
//! of the rotations tells the UI when that changes ([`tell_waits`]).

use pigeon_sdk::error::SdkError;
use pigeon_sdk::{HandleError, OwnDeviceRow, OwnDeviceState};

use super::account::Account;
use super::session::SharedState;
use crate::port::chat::ChatEvent;
use crate::port::devices::{
    DeviceFingerprintText, DeviceRow, DeviceState, DevicesFault, OwnDevices,
};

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
pub(super) async fn own_devices(shared: &SharedState) -> Result<OwnDevices, DevicesFault> {
    let handle = {
        let state = shared.borrow();
        let session = state.session.as_ref().ok_or(DevicesFault::Closed)?;
        session.handle.clone()
    };
    let rows = handle
        .own_devices()
        .await
        .map_err(|error| devices_fault(&error))?;
    let waits = handle
        .removal_waits()
        .await
        .map_err(|error| devices_fault(&error))?;
    if let Some(session) = shared.borrow_mut().session.as_mut() {
        session.removal_told.clone_from(&waits);
    }
    Ok(OwnDevices {
        rows: rows.iter().map(row_of).collect(),
        waits,
    })
}

/// Tells the UI why the removal of a device is not finished, after a round of
/// the rotations. While something waits it is told every time, and once more
/// when nothing waits any longer; after that the runtime says nothing. A read
/// that fails tells nothing: the next tick reads again.
pub(super) async fn tell_waits<A: Account>(shared: &SharedState<A>, account: &A) {
    let Ok(waits) = account.removal_waits().await else {
        return;
    };
    let mut state = shared.borrow_mut();
    let Some(session) = state.session.as_mut() else {
        return;
    };
    let told = std::mem::replace(&mut session.removal_told, waits.clone());
    if !told.is_empty() || !waits.is_empty() {
        state.emit(ChatEvent::RemovalWaits(waits));
    }
}

#[cfg(test)]
mod tests;
