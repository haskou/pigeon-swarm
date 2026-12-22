// SPDX-License-Identifier: AGPL-3.0-only
//! The Devices page of the settings: the devices of the own account, read
//! once when the page opens and again when the person presses "Try again".
//!
//! The page only shows what the account library lists. Which row is this
//! device, and the state of each row, come from the library with the rows;
//! nothing here compares a key or an id. A read that is not the one the page
//! waits for is refused, so a late answer of an earlier read never replaces a
//! newer one.

use super::{Op, Page, Refusal, Shell, ShellEffect, Step};
use crate::port::devices::{DeviceRow, DeviceState, DevicesFault};
use crate::port::first_run::Tier;

/// What the Devices page shows.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DevicesPage {
    /// The page was not opened since the shell started: it waits for nothing.
    Closed,
    /// The devices are read, for the operation `op`.
    Loading(Op),
    /// The devices the library lists, in the order it gave them. The list may
    /// be empty, and may hold no row that is this device.
    Loaded(Vec<DeviceRow>),
    /// The devices could not be read.
    Failed(DevicesFault),
}

/// What a device row offers about removing the device.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RemoveOffer {
    /// The control to remove the device.
    Remove,
    /// The line that points to another linked device.
    UseAnother,
    /// Nothing: the device is already out of the account.
    Nothing,
}

/// What the row of a device offers about removing it. A device that is
/// revoked or removed is out of the account already, so its row offers
/// nothing. The device in use never offers the control: removing it from
/// itself would leave the account open on nothing, so its row points to
/// another linked device while it is still in the account.
#[must_use]
pub const fn remove_offer(row: &DeviceRow) -> RemoveOffer {
    match (row.this_device, row.state) {
        (true, DeviceState::Active | DeviceState::Standby | DeviceState::Revoked) => {
            RemoveOffer::UseAnother
        }
        (false, DeviceState::Active | DeviceState::Standby) => RemoveOffer::Remove,
        (true, DeviceState::Removed) | (false, DeviceState::Revoked | DeviceState::Removed) => {
            RemoveOffer::Nothing
        }
    }
}

/// The protection level the row shows, given the level `tier` of this device.
/// Only this device's level is known here: another device keeps its key in a
/// way this device cannot read, so its row shows no level.
#[must_use]
pub const fn protection_of(row: &DeviceRow, tier: Option<Tier>) -> Option<Tier> {
    if row.this_device { tier } else { None }
}

/// The page of devices opens, from the menu: the devices are read.
pub(super) fn open(shell: &Shell) -> (Shell, ShellEffect) {
    let mut next = shell.clone();
    let op = next.take_op();
    next.devices = DevicesPage::Loading(op);
    (next, ShellEffect::LoadDevices { op })
}

/// "Try again" after a read that failed: the devices are read again, for a
/// new operation. Refused in any other state of the page.
pub(super) fn retry(shell: &Shell) -> Step {
    require_page(shell)?;
    if !matches!(shell.devices, DevicesPage::Failed(_)) {
        return Err(Refusal::Unexpected);
    }
    Ok(open(shell))
}

/// The answer of `own_devices` of the operation `op`.
pub(super) fn loaded(shell: &Shell, op: Op, answer: Result<Vec<DeviceRow>, DevicesFault>) -> Step {
    require_page(shell)?;
    if shell.devices != DevicesPage::Loading(op) {
        return Err(Refusal::Unexpected);
    }
    let mut next = shell.clone();
    next.devices = match answer {
        Ok(rows) => DevicesPage::Loaded(rows),
        Err(fault) => DevicesPage::Failed(fault),
    };
    Ok((next, ShellEffect::None))
}

/// Whether the Devices page is the page of the settings that is open.
fn require_page(shell: &Shell) -> Result<(), Refusal> {
    match &shell.settings {
        Some(page) if page.page == Page::Devices => Ok(()),
        Some(_) | None => Err(Refusal::Unexpected),
    }
}
