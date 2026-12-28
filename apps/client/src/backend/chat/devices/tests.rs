// SPDX-License-Identifier: AGPL-3.0-only
//! The faults and the states of the calls that list and name the devices: one
//! test per row. A store failure and a row of the library cannot be built
//! outside it, so the mapping of a row is proven by the state it maps and, with
//! a node, by `chat_backend`.

use pigeon_sdk::error::SdkError;
use pigeon_sdk::{HandleError, OwnDeviceState};

use super::{device_name_fault, devices_fault, name_own_device, shown_name, state_of};
use crate::backend::chat::session::Shared;
use crate::backend::settings::LibrarySettings;
use crate::port::chat::{LocalNameText, NameFault};
use crate::port::devices::{DeviceNameFault, DeviceState, DevicesFault, OwnDeviceId};
use crate::port::doubles::block_on;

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

#[test]
fn each_refusal_of_a_name_is_the_fault_that_says_why() {
    for error in [HandleError::Closed, HandleError::ActorPanicked] {
        assert_eq!(device_name_fault(&error), DeviceNameFault::Closed);
    }
    let unknown = HandleError::Sdk(SdkError::UnknownOwnDevice);
    assert_eq!(device_name_fault(&unknown), DeviceNameFault::NotListed);
    let other = HandleError::Sdk(SdkError::NothingReceived);
    assert_eq!(device_name_fault(&other), DeviceNameFault::Unclassified);
}

#[test]
fn a_kept_name_that_draws_nothing_is_no_name() {
    assert!(shown_name("\u{200b}").is_none());
    let name = shown_name("Laptop").map(|name| name.as_text().to_owned());
    assert_eq!(name.as_deref(), Some("Laptop"));
}

#[test]
fn a_text_that_is_no_name_is_refused_before_the_account_is_asked() {
    let (events, _read) = tokio::sync::mpsc::unbounded_channel();
    let library = LibrarySettings::defaults().expect("the defaults are taken");
    let shared = Shared::new(events, library);
    let device = OwnDeviceId::new(1);
    let named = |text: &str| {
        let text = LocalNameText::new(text.to_owned());
        block_on(name_own_device(&shared, device, Some(&text)))
    };
    for (text, fault) in [
        ("", NameFault::Empty),
        ("\u{200b}", NameFault::Empty),
        ("My\u{7}desk", NameFault::ControlCharacter),
        (&"a".repeat(129), NameFault::TooLong),
    ] {
        assert_eq!(named(text), Err(DeviceNameFault::Text(fault)));
    }
    // The control: a name goes on to the account, and none is open.
    assert_eq!(named("My desk"), Err(DeviceNameFault::Closed));
    let cleared = block_on(name_own_device(&shared, device, None));
    assert_eq!(cleared, Err(DeviceNameFault::Closed));
}
