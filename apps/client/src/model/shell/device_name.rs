// SPDX-License-Identifier: AGPL-3.0-only
//! The name of an own device: the dialog, the call, and what the row shows
//! after it.
//!
//! The name is for this device only, as the alias of a contact is: the account
//! library keeps it in the profile file and never publishes or sends it. One
//! name changes at a time, and nothing is saved before "Save". A name goes from
//! its row at once, with no question.
//!
//! After an answer the row changes in place, for the library keeps a name as it
//! got it. A list that is read again meanwhile is read once more, because it may
//! have been read before the change.
//!
//! [`DeviceNaming`] says which device is named and never the name.

use super::alias::trimmed;
use super::settings::require_page;
use super::{DevicesPage, Op, Page, Refusal, Shell, ShellEffect, Step, devices};
use crate::port::chat::{LocalNameText, NameFault};
use crate::port::devices::{DeviceNameFault, DeviceRow, OwnDeviceId};

/// Where the change of the name of an own device is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DeviceNaming {
    /// Nothing runs and nothing was refused.
    Idle,
    /// The dialog for `device`. `fault` says why the last save failed; the name
    /// is as it was then, and the same button tries again.
    Asking {
        /// The device.
        device: OwnDeviceId,
        /// Why the last save failed.
        fault: Option<DeviceNameFault>,
    },
    /// The save of the name of `device` runs, for the operation `op`.
    Saving {
        /// The device.
        device: OwnDeviceId,
        /// The operation that asked.
        op: Op,
    },
    /// The removal of the name of `device` runs, for the operation `op`.
    Clearing {
        /// The device.
        device: OwnDeviceId,
        /// The operation that asked.
        op: Op,
    },
    /// The last removal failed; the name is as it was, and the same button of
    /// the row tries again.
    NotCleared {
        /// The device.
        device: OwnDeviceId,
        /// Why.
        fault: DeviceNameFault,
    },
}

impl DeviceNaming {
    /// The device of the open dialog, or `None` while no dialog is open.
    #[must_use]
    pub const fn dialog(self) -> Option<OwnDeviceId> {
        match self {
            Self::Asking { device, .. } | Self::Saving { device, .. } => Some(device),
            Self::Idle | Self::Clearing { .. } | Self::NotCleared { .. } => None,
        }
    }

    /// What is left when the page closes: a call that runs, whose answer still
    /// comes.
    pub(super) const fn left(self) -> Self {
        match self {
            Self::Saving { .. } | Self::Clearing { .. } => self,
            Self::Idle | Self::Asking { .. } | Self::NotCleared { .. } => Self::Idle,
        }
    }

    /// Whether another change can begin.
    const fn free(self) -> Result<(), Refusal> {
        match self {
            Self::Idle | Self::NotCleared { .. } => Ok(()),
            Self::Asking { .. } => Err(Refusal::Unexpected),
            Self::Saving { .. } | Self::Clearing { .. } => Err(Refusal::Busy),
        }
    }
}

/// A press about the name of an own device.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DeviceNamePress {
    /// "Give a name" or "Change name" on the row of the device: the dialog.
    Ask(OwnDeviceId),
    /// "Cancel", the cross and the backdrop of the dialog.
    Cancel,
    /// "Remove name" on the row of the device.
    Clear(OwnDeviceId),
}

/// The row of `device` on the page, when the page shows it.
fn listed(shell: &Shell, device: OwnDeviceId) -> Option<&DeviceRow> {
    match &shell.devices {
        DevicesPage::Loaded { rows, .. } => rows.iter().find(|row| row.id == device),
        DevicesPage::Closed | DevicesPage::Loading(_) | DevicesPage::Failed(_) => None,
    }
}

/// This shell with the state `naming`.
fn at(shell: &Shell, naming: DeviceNaming) -> Shell {
    Shell {
        device_naming: naming,
        ..shell.clone()
    }
}

/// The press `press`.
pub(super) fn pressed(shell: &Shell, press: DeviceNamePress) -> Step {
    match press {
        DeviceNamePress::Ask(device) => ask(shell, device),
        DeviceNamePress::Cancel => cancel(shell),
        DeviceNamePress::Clear(device) => clear(shell, device),
    }
}

/// The dialog for `device` opens. Every device of the list can have a name, a
/// removed one too.
fn ask(shell: &Shell, device: OwnDeviceId) -> Step {
    require_page(shell, Page::Devices)?;
    shell.device_naming.free()?;
    listed(shell, device).ok_or(Refusal::Unexpected)?;
    let asking = DeviceNaming::Asking {
        device,
        fault: None,
    };
    Ok((at(shell, asking), ShellEffect::None))
}

/// The dialog closes and nothing is saved. A save that runs cannot be
/// cancelled.
fn cancel(shell: &Shell) -> Step {
    match shell.device_naming {
        DeviceNaming::Asking { .. } => Ok((at(shell, DeviceNaming::Idle), ShellEffect::None)),
        DeviceNaming::Saving { .. } => Err(Refusal::Busy),
        DeviceNaming::Idle | DeviceNaming::Clearing { .. } | DeviceNaming::NotCleared { .. } => {
            Err(Refusal::Unexpected)
        }
    }
}

/// The name of `device` goes. A device with no name has nothing to remove.
fn clear(shell: &Shell, device: OwnDeviceId) -> Step {
    require_page(shell, Page::Devices)?;
    shell.device_naming.free()?;
    if listed(shell, device).is_none_or(|row| row.name.is_none()) {
        return Err(Refusal::Unexpected);
    }
    let mut next = shell.clone();
    let op = next.take_op();
    next.device_naming = DeviceNaming::Clearing { device, op };
    let name = None;
    Ok((next, ShellEffect::NameOwnDevice { op, device, name }))
}

/// "Save", with the text as typed.
pub(super) fn submit(shell: &Shell, typed: &LocalNameText) -> Step {
    let device = match shell.device_naming {
        DeviceNaming::Asking { device, .. } => device,
        DeviceNaming::Saving { .. } => return Err(Refusal::Busy),
        DeviceNaming::Idle | DeviceNaming::Clearing { .. } | DeviceNaming::NotCleared { .. } => {
            return Err(Refusal::Unexpected);
        }
    };
    let Some(name) = trimmed(typed) else {
        let asking = DeviceNaming::Asking {
            device,
            fault: Some(DeviceNameFault::Text(NameFault::Empty)),
        };
        return Ok((at(shell, asking), ShellEffect::None));
    };
    let mut next = shell.clone();
    let op = next.take_op();
    next.device_naming = DeviceNaming::Saving { device, op };
    let name = Some(name);
    Ok((next, ShellEffect::NameOwnDevice { op, device, name }))
}

/// The answer of `name_own_device` of the operation `op`, which asked for
/// `name`. Only the change that waits takes it. A failure keeps the name and
/// says why, where the change was asked for.
pub(super) fn named(
    shell: &Shell,
    op: Op,
    name: Option<LocalNameText>,
    answer: Result<(), DeviceNameFault>,
) -> Step {
    let (device, refused): (_, fn(_, _) -> _) = match shell.device_naming {
        DeviceNaming::Saving { device, op: runs } if runs == op => {
            (device, |device, fault| DeviceNaming::Asking {
                device,
                fault: Some(fault),
            })
        }
        DeviceNaming::Clearing { device, op: runs } if runs == op => (device, |device, fault| {
            DeviceNaming::NotCleared { device, fault }
        }),
        DeviceNaming::Idle
        | DeviceNaming::Asking { .. }
        | DeviceNaming::Saving { .. }
        | DeviceNaming::Clearing { .. }
        | DeviceNaming::NotCleared { .. } => return Err(Refusal::Unexpected),
    };
    if let Err(fault) = answer {
        // On a page that was left there is nothing to say it beside.
        let naming =
            if require_page(shell, Page::Devices).is_ok() && listed(shell, device).is_some() {
                refused(device, fault)
            } else {
                DeviceNaming::Idle
            };
        return Ok((at(shell, naming), ShellEffect::None));
    }
    let mut next = at(shell, DeviceNaming::Idle);
    match &mut next.devices {
        DevicesPage::Loading(_) => return Ok(devices::open(&next)),
        DevicesPage::Loaded { rows, .. } => {
            if let Some(row) = rows.iter_mut().find(|row| row.id == device) {
                row.name = name;
            }
        }
        DevicesPage::Closed | DevicesPage::Failed(_) => {}
    }
    Ok((next, ShellEffect::None))
}
