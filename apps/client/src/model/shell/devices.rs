// SPDX-License-Identifier: AGPL-3.0-only
//! The Devices page of the settings: the devices of the own account, read
//! once when the page opens and again when the person presses "Try again".
//!
//! The page only shows what the account library lists. Which row is this
//! device, and the state of each row, come from the library with the rows;
//! nothing here compares a key or an id. A read that is not the one the page
//! waits for is refused, so a late answer of an earlier read never replaces a
//! newer one.
//!
//! While the removal of a device is not finished the page says why, one cause
//! at a time ([`first_wait`]). The cause comes with the devices, and then from
//! the runtime after each round of its rotations. No other page shows it.
//!
//! An open conversation needs one fact of the same list: whether the account
//! has two or more active devices ([`ActiveDevices`]). It is read each time a
//! conversation opens, and taken from the page too.

use std::fmt;

use super::settings::require_page;
use super::{Op, Page, Refusal, Shell, ShellEffect, Step};
use crate::port::devices::{DeviceRow, DeviceState, DevicesFault, OwnDevices, RemovalWait};
use crate::port::first_run::Tier;

/// What the Devices page shows.
#[derive(Clone, PartialEq, Eq)]
pub enum DevicesPage {
    /// The page was not opened since the shell started: it waits for nothing.
    Closed,
    /// The devices are read, for the operation `op`.
    Loading(Op),
    /// The devices the library lists, in the order it gave them. The list may
    /// be empty, and may hold no row that is this device.
    Loaded {
        /// The devices.
        rows: Vec<DeviceRow>,
        /// Why the removal of a device is not finished, or `None` when nothing
        /// waits.
        removal: Option<RemovalWait>,
    },
    /// The devices could not be read.
    Failed(DevicesFault),
}

/// Prints how many devices there are and none of them: a row holds a name.
impl fmt::Debug for DevicesPage {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Closed => formatter.write_str("Closed"),
            Self::Loading(op) => formatter.debug_tuple("Loading").field(op).finish(),
            Self::Loaded { rows, removal } => formatter
                .debug_struct("Loaded")
                .field("rows", &rows.len())
                .field("removal", removal)
                .finish(),
            Self::Failed(fault) => formatter.debug_tuple("Failed").field(fault).finish(),
        }
    }
}

/// Whether the account has two or more active devices, as the last read said.
/// A read that failed says no, so no conversation claims another device. A
/// device linked or removed while a conversation stays open counts from the
/// next opening of a conversation or of the Devices page.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ActiveDevices {
    /// The read of an opened conversation that is awaited.
    asked: Option<Op>,
    /// Two or more devices of the account are active.
    several: bool,
}

impl ActiveDevices {
    /// Nothing was read yet.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            asked: None,
            several: false,
        }
    }

    /// Whether two or more devices of the account are active.
    #[must_use]
    pub const fn several(self) -> bool {
        self.several
    }

    /// Takes what a read of the devices gave.
    fn learn(&mut self, answer: &Result<OwnDevices, DevicesFault>) {
        self.several = answer.as_ref().is_ok_and(|devices| {
            let active = devices
                .rows
                .iter()
                .filter(|row| row.state == DeviceState::Active);
            active.count() > 1
        });
    }
}

impl Default for ActiveDevices {
    fn default() -> Self {
        Self::new()
    }
}

/// A conversation opened: the devices are read for it.
pub(super) fn ask(mut shell: Shell) -> (Shell, ShellEffect) {
    let op = shell.take_op();
    shell.active_devices.asked = Some(op);
    (shell, ShellEffect::LoadDevices { op })
}

/// What a device row offers about removing the device.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RemoveOffer {
    /// The control to remove the device.
    Remove,
    /// The line that says that this app cannot remove the device yet.
    UseAnother,
    /// Nothing: the device is already out of the account.
    Nothing,
}

/// What the row of a device offers about removing it. A removed device is out
/// of the account already, so its row offers nothing, and neither does the row
/// of another device that is revoked. The device in use never offers the
/// control: removing it from itself would leave the account open on nothing, so
/// its row says that the app cannot remove it yet, until it is removed.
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
    require_page(shell, Page::Devices)?;
    if !matches!(shell.devices, DevicesPage::Failed(_)) {
        return Err(Refusal::Unexpected);
    }
    Ok(open(shell))
}

/// The answer of `own_devices` of the operation `op`: for an opened
/// conversation, or for the page.
pub(super) fn loaded(shell: &Shell, op: Op, answer: Result<OwnDevices, DevicesFault>) -> Step {
    if shell.active_devices.asked == Some(op) {
        let mut next = shell.clone();
        next.active_devices.asked = None;
        next.active_devices.learn(&answer);
        return Ok((next, ShellEffect::None));
    }
    require_page(shell, Page::Devices)?;
    if shell.devices != DevicesPage::Loading(op) {
        return Err(Refusal::Unexpected);
    }
    let mut next = shell.clone();
    next.active_devices.learn(&answer);
    next.devices = match answer {
        Ok(OwnDevices { rows, waits }) => DevicesPage::Loaded {
            rows,
            removal: first_wait(&waits),
        },
        Err(fault) => DevicesPage::Failed(fault),
    };
    Ok((next, ShellEffect::None))
}

/// The runtime says why the removal of a device is not finished. A page that is
/// not read yet, or could not be read, waits for its own read.
pub(super) fn waits_changed(shell: &Shell, waits: &[RemovalWait]) -> (Shell, ShellEffect) {
    let mut next = shell.clone();
    if let DevicesPage::Loaded { removal, .. } = &mut next.devices {
        *removal = first_wait(waits);
    }
    (next, ShellEffect::None)
}

/// The one cause of `waits` the page shows: a node that refused, then a failure
/// of this device, then a node that gave no answer, then the contacts.
#[must_use]
pub fn first_wait(waits: &[RemovalWait]) -> Option<RemovalWait> {
    waits.iter().copied().min_by_key(|wait| match wait {
        RemovalWait::Refused => 0_u8,
        RemovalWait::LocalFailure => 1,
        RemovalWait::NoAnswer => 2,
        RemovalWait::ContactsNotTold => 3,
    })
}
