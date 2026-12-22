// SPDX-License-Identifier: AGPL-3.0-only
//! The faults and the states of the call that lists the devices: one test per
//! row. A row of the library cannot be built outside it, so the mapping of a
//! row is proven by the state it maps and, with a node, by `chat_backend`.

use pigeon_sdk::error::SdkError;
use pigeon_sdk::{HandleError, OwnDeviceState};

use super::{devices_fault, state_of};
use crate::port::devices::{DeviceState, DevicesFault};

#[test]
fn a_closed_account_is_a_closed_fault() {
    for error in [HandleError::Closed, HandleError::ActorPanicked] {
        assert_eq!(devices_fault(&error), DevicesFault::Closed);
    }
}

#[test]
fn any_other_error_is_the_generic_fault() {
    let other = HandleError::Sdk(SdkError::NothingReceived);
    assert_eq!(devices_fault(&other), DevicesFault::Unclassified);
}

#[test]
fn each_state_of_the_library_is_the_state_of_the_port_with_the_same_name() {
    assert_eq!(state_of(OwnDeviceState::Active), DeviceState::Active);
    assert_eq!(state_of(OwnDeviceState::Standby), DeviceState::Standby);
    assert_eq!(state_of(OwnDeviceState::Revoked), DeviceState::Revoked);
    assert_eq!(state_of(OwnDeviceState::Removed), DeviceState::Removed);
}
