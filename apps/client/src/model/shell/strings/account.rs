// SPDX-License-Identifier: AGPL-3.0-only
//! The words of the Account and Devices pages that depend on a state of the
//! model: the chip of a device that is not active, the protection of this
//! device, why the removal of a device is not finished, and the notice of a
//! read that failed.
//!
//! The labels of the protection of this device are the ones the first run
//! shows ([`crate::model::first_run::strings::ready::tier`]); no second
//! wording of them exists.

use crate::model::first_run::strings::{Notice, level_tone, ready};
use crate::model::shell::strings::CLOSED;
use crate::port::devices::{DeviceState, DevicesFault, RemovalWait};
use crate::port::first_run::Tier;
use crate::text::look::ChipTone;
use crate::text::shell::{devices as key, notice};
use crate::text::{Key, NoArgs};

/// The chip of a device that is not active. An active device says nothing
/// beyond its row.
#[must_use]
pub const fn state_chip(state: DeviceState) -> Option<(ChipTone, Key<NoArgs>)> {
    match state {
        DeviceState::Active => None,
        DeviceState::Standby => Some((ChipTone::Quiet, key::STATE_STANDBY)),
        DeviceState::Revoked => Some((ChipTone::Warn, key::STATE_REVOKED)),
        DeviceState::Removed => Some((ChipTone::Warn, key::STATE_REMOVED)),
    }
}

/// The chip of the protection of this device, with the words and the tone of
/// the first run.
#[must_use]
pub const fn protection_chip(tier: Tier) -> (ChipTone, Key<NoArgs>) {
    (level_tone(Some(tier)), ready::tier(tier))
}

/// Why the removal of a device is not finished. No text gives a time or a
/// count, or says what the removed device can read.
#[must_use]
pub const fn removal_wait(wait: RemovalWait) -> Key<NoArgs> {
    match wait {
        RemovalWait::Refused => key::REMOVAL_REFUSED,
        RemovalWait::LocalFailure => key::REMOVAL_LOCAL,
        RemovalWait::NoAnswer => key::REMOVAL_NO_ANSWER,
        RemovalWait::ContactsNotTold => key::REMOVAL_MESSAGES,
    }
}

/// Why the devices were not read.
#[must_use]
pub const fn devices_fault(fault: DevicesFault) -> Notice {
    match fault {
        DevicesFault::Store => Notice::danger(key::NOT_READ_TITLE, key::STORE_TEXT),
        DevicesFault::Closed => CLOSED,
        DevicesFault::Unclassified => Notice::danger(key::NOT_READ_TITLE, notice::TRY_AGAIN_TEXT),
    }
}
