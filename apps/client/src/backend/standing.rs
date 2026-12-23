// SPDX-License-Identifier: AGPL-3.0-only
//! Whether this device still belongs to the account it holds.
//!
//! The account library keeps the own device list in the profile and says the
//! state of each key of it. The state of this device is read there, once,
//! right after a session starts, and no node is asked. A device that was
//! removed opens for reading only, and one whose state is not known does not
//! open (`docs/security/desktop-client.md`, rule 23b).

use pigeon_sdk::{Handle, OwnDeviceRow, OwnDeviceState};
use tokio::runtime::Runtime;

/// What the own device list says about this device.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Standing {
    /// It is a device of the account, active or on standby.
    InAccount,
    /// It was removed from the account.
    Removed,
    /// The list cannot be read, or it does not name this device.
    NotRead,
}

/// Reads the standing of this device from the profile `handle` holds.
pub(super) fn of_this_device(runtime: &Runtime, handle: &Handle) -> Standing {
    match runtime.block_on(handle.own_devices()) {
        Ok(rows) => standing_of(
            rows.iter()
                .filter(|row| row.is_this_device())
                .map(OwnDeviceRow::state),
        ),
        Err(_) => Standing::NotRead,
    }
}

/// The standing the states of the rows of this device give. One removed row is
/// enough, and no row at all says nothing: it is never read as a member.
fn standing_of(states: impl Iterator<Item = OwnDeviceState>) -> Standing {
    states.fold(Standing::NotRead, |found, state| match (found, state) {
        (Standing::Removed, _) | (_, OwnDeviceState::Removed | OwnDeviceState::Revoked) => {
            Standing::Removed
        }
        (
            Standing::NotRead | Standing::InAccount,
            OwnDeviceState::Active | OwnDeviceState::Standby,
        ) => Standing::InAccount,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_active_and_a_standby_device_belong_to_the_account() {
        for state in [OwnDeviceState::Active, OwnDeviceState::Standby] {
            assert_eq!(standing_of([state].into_iter()), Standing::InAccount);
        }
    }

    #[test]
    fn a_removed_row_of_this_device_wins_over_every_other() {
        for state in [OwnDeviceState::Removed, OwnDeviceState::Revoked] {
            for rows in [
                vec![state],
                vec![OwnDeviceState::Active, state],
                vec![state, OwnDeviceState::Active],
            ] {
                assert_eq!(standing_of(rows.into_iter()), Standing::Removed);
            }
        }
    }

    #[test]
    fn a_list_without_this_device_is_a_state_that_was_not_read() {
        assert_eq!(standing_of(std::iter::empty()), Standing::NotRead);
    }
}
