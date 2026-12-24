// SPDX-License-Identifier: AGPL-3.0-only
//! The calls of the chat port on the devices of a contact, and the wake that
//! says that they changed.
//!
//! The library ends a change only by the value it listed, and that value cannot
//! be copied. So the runtime keeps the values of one list, the last one of the
//! whole app, each under a number, and the UI holds the numbers only. Two lists
//! of one contact held at a time could end a removal that nobody saw.
//!
//! A list and an ending never overlap: both hold [`Listed`] for their whole
//! call. An ending uses the list up, whatever it comes to: the one value goes to
//! the library and the other is dropped. The lists go with the account, at a
//! lock and at the quit, and nothing of them is stored.

use std::rc::Rc;

use pigeon_sdk::handle::ContactDeviceNoticeWake;
use pigeon_sdk::{ContactDeviceChange, ContactDeviceChangeKind, HandleError};
use tokio::sync::Mutex;
use tokio::sync::mpsc::UnboundedSender;

use super::session::SharedState;
use crate::port::chat::{
    AccountKey, ChatEvent, DeviceLine, DeviceLineId, DeviceLineKind, DeviceLinesFault, NotEnded,
};

/// The values of the last list, each under the number the UI was given.
pub(super) type Listed = Rc<Mutex<Vec<(DeviceLineId, ContactDeviceChange)>>>;

/// The port call `contact_devices`.
pub(super) async fn contact_devices(
    shared: &SharedState,
    key: AccountKey,
) -> Result<Vec<DeviceLine>, DeviceLinesFault> {
    let (handle, account, listed) = {
        let state = shared.borrow();
        let session = state.session.as_ref().ok_or(DeviceLinesFault::Closed)?;
        (
            session.handle.clone(),
            session.accounts.get(&key).copied(),
            Rc::clone(&session.device_changes),
        )
    };
    let mut held = listed.lock().await;
    held.clear();
    let account = account.ok_or(DeviceLinesFault::NotRead)?;
    let changes = handle
        .contact_device_changes(account)
        .await
        .map_err(|error| lines_fault(&error))?;
    let numbered: Vec<_> = {
        let mut state = shared.borrow_mut();
        changes
            .into_iter()
            .map(|change| (state.next_device_line(), change))
            .collect()
    };
    let lines = numbered
        .iter()
        .map(|(id, change)| line_of(*id, change))
        .collect::<Option<_>>()
        .ok_or(DeviceLinesFault::NotRead)?;
    *held = numbered;
    Ok(lines)
}

/// The port call `end_contact_devices`. A number that the last list did not
/// give asks the library nothing.
pub(super) async fn end_contact_devices(
    shared: &SharedState,
    line: DeviceLineId,
) -> Result<(), NotEnded> {
    let (handle, listed) = {
        let state = shared.borrow();
        let session = state.session.as_ref().ok_or(NotEnded)?;
        (session.handle.clone(), Rc::clone(&session.device_changes))
    };
    let mut held = listed.lock().await;
    let change = std::mem::take(&mut *held)
        .into_iter()
        .find(|(id, _)| *id == line)
        .map(|(_, change)| change)
        .ok_or(NotEnded)?;
    handle
        .acknowledge_contact_device_change(change)
        .await
        .map_err(|_error| NotEnded)
}

/// Tells the UI of each `wake`, until the account closes. It holds no account
/// and names no contact, so the UI alone says which list is read again.
pub(super) async fn tell_changes(
    mut wake: ContactDeviceNoticeWake,
    events: UnboundedSender<ChatEvent>,
) {
    while wake.next().await.is_some() {
        if events.send(ChatEvent::ContactDevicesChanged).is_err() {
            return;
        }
    }
}

/// The line numbered `id` for `change`; `None` for a kind that this app does not
/// know, which cannot be shown.
fn line_of(id: DeviceLineId, change: &ContactDeviceChange) -> Option<DeviceLine> {
    Some(DeviceLine {
        id,
        kind: kind_of(change.kind())?,
        count: change.count(),
        seen_unix_s: change.last_seen(),
    })
}

/// The kind of the port for the kind `kind` of the library.
const fn kind_of(kind: ContactDeviceChangeKind) -> Option<DeviceLineKind> {
    match kind {
        ContactDeviceChangeKind::Removed => Some(DeviceLineKind::Removed),
        ContactDeviceChangeKind::Added => Some(DeviceLineKind::Added),
        _ => None,
    }
}

/// Why a list was not read.
const fn lines_fault(error: &HandleError) -> DeviceLinesFault {
    match error {
        HandleError::Closed | HandleError::ActorPanicked => DeviceLinesFault::Closed,
        _ => DeviceLinesFault::NotRead,
    }
}

#[cfg(test)]
mod tests;
