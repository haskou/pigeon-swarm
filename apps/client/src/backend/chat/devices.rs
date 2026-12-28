// SPDX-License-Identifier: AGPL-3.0-only
//! The calls of the chat port that list the devices of the own account and
//! name one.
//!
//! The library decides the state of each row and whether it is this device, and
//! the client keeps none of it. A row leaves here as the text of its
//! fingerprint, its state, its name and a number; the session keeps the key
//! behind the number, and the library names a device by that key.
//!
//! A typed name goes through the check of every local name
//! ([`naming::checked`]). No name is written to a log.
//!
//! With the rows goes why the removal of a device is not finished, and the tick
//! of the rotations tells the UI when that changes ([`tell_waits`]).

use pigeon_sdk::error::SdkError;
use pigeon_sdk::{HandleError, OwnDeviceRow, OwnDeviceState};

use super::account::Account;
use super::naming;
use super::session::SharedState;
use crate::port::chat::{ChatEvent, LocalNameText};
use crate::port::devices::{
    DeviceFingerprintText, DeviceNameFault, DeviceRow, DeviceState, DevicesFault, OwnDeviceId,
    OwnDevices,
};
use crate::text::names::first_visible;

/// Why the devices were not read.
pub(super) const fn devices_fault(error: &HandleError) -> DevicesFault {
    match error {
        HandleError::Closed | HandleError::ActorPanicked => DevicesFault::Closed,
        HandleError::Sdk(SdkError::Store(_)) => DevicesFault::Store,
        _ => DevicesFault::Unclassified,
    }
}

/// Why the library did not change the name of a device.
pub(super) const fn device_name_fault(error: &HandleError) -> DeviceNameFault {
    match error {
        HandleError::Closed | HandleError::ActorPanicked => DeviceNameFault::Closed,
        HandleError::Sdk(SdkError::UnknownOwnDevice) => DeviceNameFault::NotListed,
        HandleError::Sdk(SdkError::Store(_)) => DeviceNameFault::Store,
        _ => DeviceNameFault::Unclassified,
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

/// The name of a device as the row carries it. One that draws nothing is no
/// name.
fn shown_name(name: &str) -> Option<LocalNameText> {
    first_visible(name).map(|_| LocalNameText::new(name.to_owned()))
}

/// The row of the port for `row`, numbered `id`.
fn row_of(id: OwnDeviceId, row: &OwnDeviceRow) -> DeviceRow {
    DeviceRow {
        id,
        name: row.local_name().and_then(shown_name),
        fingerprint: DeviceFingerprintText::new(row.fingerprint().to_string()),
        state: state_of(row.state()),
        this_device: row.is_this_device(),
    }
}

/// The port call `own_devices`. A session that ended while the library was read
/// has no list.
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
    let mut state = shared.borrow_mut();
    let session = state.session.as_mut().ok_or(DevicesFault::Closed)?;
    session.removal_told.clone_from(&waits);
    let numbered = rows
        .iter()
        .map(|row| Some(row_of(state.own_device(row.key())?, row)));
    let rows = numbered
        .collect::<Option<_>>()
        .ok_or(DevicesFault::Closed)?;
    Ok(OwnDevices { rows, waits })
}

/// The port call `name_own_device`. A text that is no name, and a number that no
/// list gave, ask the library nothing.
pub(super) async fn name_own_device(
    shared: &SharedState,
    device: OwnDeviceId,
    text: Option<&LocalNameText>,
) -> Result<(), DeviceNameFault> {
    let name = text
        .map(naming::checked)
        .transpose()
        .map_err(DeviceNameFault::Text)?;
    let (handle, key) = {
        let state = shared.borrow();
        let session = state.session.as_ref().ok_or(DeviceNameFault::Closed)?;
        let held = session.own_devices.iter().find(|(id, _)| *id == device);
        let (_, key) = held.ok_or(DeviceNameFault::NotListed)?;
        (session.handle.clone(), *key)
    };
    match name {
        Some(name) => handle.set_own_device_local_name(&key, name).await,
        None => handle.clear_own_device_local_name(&key).await,
    }
    .map_err(|error| device_name_fault(&error))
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
