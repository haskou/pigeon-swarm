// SPDX-License-Identifier: AGPL-3.0-only
//! The name of an own device: the dialog, the calls, the row after them, and
//! the answers that come late. Nothing is saved before "Save", and a text with
//! nothing in it makes no call.

use std::fmt::Debug;

use super::conversation::listed;
use super::devices::{answered, loaded_event, op_of, page_press};
use super::{moved, op, refused, user};
use crate::model::shell::{
    DeviceNamePress, DeviceNaming, DevicesPage, Op, Page, PortAnswer, Refusal, Shell, ShellEffect,
    ShellEvent, UserEvent,
};
use crate::port::chat::{LocalNameText, NameFault};
use crate::port::devices::{
    DeviceNameFault, DeviceRow, DeviceState, DevicesFault, OwnDeviceId, OwnDevices,
};
use crate::port::doubles::chat::{device, named_device};
use crate::test_probes::implements;

/// The number of the device `digit` of the double.
const fn id(digit: u64) -> OwnDeviceId {
    OwnDeviceId::new(digit)
}

/// The text `typed`, as the form sends it.
fn text(typed: &str) -> LocalNameText {
    LocalNameText::new(typed.to_owned())
}

/// The press `press` about a name.
fn press(press: DeviceNamePress) -> ShellEvent {
    user(UserEvent::DeviceName(press))
}

/// The save of `typed`.
fn save(typed: &str) -> ShellEvent {
    user(UserEvent::DeviceNameSubmitted(text(typed)))
}

/// The answer of the change `op` to `name`.
fn named(op: Op, name: Option<&str>, answer: Result<(), DeviceNameFault>) -> ShellEvent {
    ShellEvent::Port(PortAnswer::OwnDeviceNamed {
        op,
        name: name.map(text),
        answer,
    })
}

/// This device (1), another with the name "Laptop" (2) and a removed one (3).
fn rows() -> Vec<DeviceRow> {
    vec![
        device(1, DeviceState::Active, true),
        named_device(device(2, DeviceState::Active, false), "Laptop"),
        device(3, DeviceState::Removed, false),
    ]
}

/// The Devices page with [`rows`].
fn on_page() -> Shell {
    answered(Ok(rows()))
}

/// The names on the page of `shell`, by row.
#[track_caller]
fn names(shell: &Shell) -> Vec<Option<String>> {
    let DevicesPage::Loaded { rows, .. } = &shell.devices else {
        panic!("the devices are not listed: {:?}", shell.devices);
    };
    rows.iter()
        .map(|row| row.name.as_ref().map(|name| name.as_text().to_owned()))
        .collect()
}

/// The operation of the change that `effect` asks for, with its device and its
/// name.
#[track_caller]
fn change_of(effect: ShellEffect) -> (Op, OwnDeviceId, Option<String>) {
    let ShellEffect::NameOwnDevice { op, device, name } = effect else {
        panic!("no change of a name in {effect:?}");
    };
    (op, device, name.map(|name| name.as_text().to_owned()))
}

/// The page while the save of "Desk" for the device `digit` runs.
fn saving(digit: u64) -> (Shell, Op) {
    let mut shell = on_page();
    moved(&mut shell, press(DeviceNamePress::Ask(id(digit))));
    let (op, ..) = change_of(moved(&mut shell, save("Desk")));
    (shell, op)
}

/// The page while the removal of the name of the device 2 runs.
fn clearing() -> (Shell, Op) {
    let mut shell = on_page();
    let (op, ..) = change_of(moved(&mut shell, press(DeviceNamePress::Clear(id(2)))));
    (shell, op)
}

#[test]
fn every_device_of_the_list_can_be_asked_for_a_name_and_nothing_is_saved_yet() {
    for digit in 1..=3 {
        let mut shell = on_page();
        let effect = moved(&mut shell, press(DeviceNamePress::Ask(id(digit))));
        assert_eq!(effect, ShellEffect::None);
        assert_eq!(shell.device_naming.dialog(), Some(id(digit)));
        assert!(shell.dialog_open());
        assert_eq!(names(&shell), names(&on_page()));
    }
}

#[test]
fn a_device_that_is_not_listed_and_a_page_that_lists_none_open_no_dialog() {
    let failed = answered(Err(DevicesFault::Store));
    let mut elsewhere = on_page();
    moved(&mut elsewhere, page_press(Page::Privacy));
    for (mut shell, digit) in [(on_page(), 9), (failed, 1), (elsewhere, 1), (listed(), 1)] {
        for asked in [
            DeviceNamePress::Ask(id(digit)),
            DeviceNamePress::Clear(id(digit)),
        ] {
            assert_eq!(refused(&mut shell, press(asked)), Refusal::Unexpected);
        }
    }
}

#[test]
fn a_save_asks_for_the_name_without_the_spaces_around_it_and_changes_that_row_only() {
    let mut shell = on_page();
    moved(&mut shell, press(DeviceNamePress::Ask(id(1))));
    let (op, device, name) = change_of(moved(&mut shell, save("  My desk ")));
    assert_eq!((device, name.as_deref()), (id(1), Some("My desk")));
    assert_eq!(shell.device_naming, DeviceNaming::Saving { device, op });
    assert!(shell.dialog_open());
    // The row keeps what it had until the library answered.
    assert_eq!(names(&shell), names(&on_page()));
    let effect = moved(&mut shell, named(op, Some("My desk"), Ok(())));
    assert_eq!(effect, ShellEffect::None);
    assert_eq!(shell.device_naming, DeviceNaming::Idle);
    assert!(!shell.dialog_open());
    let shown = [Some("My desk".to_owned()), Some("Laptop".to_owned()), None];
    assert_eq!(names(&shell), shown);
}

#[test]
fn two_devices_can_have_the_same_name() {
    let mut shell = on_page();
    moved(&mut shell, press(DeviceNamePress::Ask(id(1))));
    let (op, ..) = change_of(moved(&mut shell, save("Laptop")));
    moved(&mut shell, named(op, Some("Laptop"), Ok(())));
    let laptop = || Some("Laptop".to_owned());
    assert_eq!(names(&shell), [laptop(), laptop(), None]);
}

#[test]
fn a_text_with_nothing_in_it_makes_no_call_and_says_so() {
    for typed in ["", "   ", "\t\n"] {
        let mut shell = on_page();
        moved(&mut shell, press(DeviceNamePress::Ask(id(2))));
        assert_eq!(moved(&mut shell, save(typed)), ShellEffect::None);
        let fault = Some(DeviceNameFault::Text(NameFault::Empty));
        let device = id(2);
        assert_eq!(shell.device_naming, DeviceNaming::Asking { device, fault });
        assert_eq!(names(&shell), names(&on_page()));
    }
}

#[test]
fn a_refused_save_stays_on_the_dialog_and_the_same_button_tries_again() {
    let (mut shell, op) = saving(2);
    let refusal = DeviceNameFault::Store;
    moved(&mut shell, named(op, Some("Desk"), Err(refusal)));
    let asking = DeviceNaming::Asking {
        device: id(2),
        fault: Some(refusal),
    };
    assert_eq!(shell.device_naming, asking);
    assert_eq!(names(&shell), names(&on_page()));
    let (again, ..) = change_of(moved(&mut shell, save("Desk")));
    assert_ne!(again, op);
}

#[test]
fn a_name_is_removed_at_once_with_no_dialog_and_goes_from_its_row_after_the_answer() {
    let mut shell = on_page();
    let effect = moved(&mut shell, press(DeviceNamePress::Clear(id(2))));
    let (op, device, name) = change_of(effect);
    assert_eq!((device, name), (id(2), None));
    assert!(!shell.dialog_open());
    assert_eq!(names(&shell), names(&on_page()));
    moved(&mut shell, named(op, None, Ok(())));
    assert_eq!(names(&shell), [None, None, None]);
    assert_eq!(shell.device_naming, DeviceNaming::Idle);
}

#[test]
fn a_device_with_no_name_has_none_to_remove() {
    let mut shell = on_page();
    let clear = press(DeviceNamePress::Clear(id(1)));
    assert_eq!(refused(&mut shell, clear), Refusal::Unexpected);
}

#[test]
fn a_refused_removal_keeps_the_name_and_another_change_can_follow() {
    let (mut shell, op) = clearing();
    let fault = DeviceNameFault::Store;
    moved(&mut shell, named(op, None, Err(fault)));
    let device = id(2);
    assert_eq!(
        shell.device_naming,
        DeviceNaming::NotCleared { device, fault }
    );
    assert_eq!(names(&shell), names(&on_page()));
    let mut again = shell.clone();
    let (next, ..) = change_of(moved(&mut again, press(DeviceNamePress::Clear(device))));
    assert_ne!(next, op);
    moved(&mut shell, press(DeviceNamePress::Ask(id(1))));
    assert_eq!(shell.device_naming.dialog(), Some(id(1)));
}

#[test]
fn one_change_runs_at_a_time() {
    for (mut shell, _) in [saving(1), clearing()] {
        for asked in [DeviceNamePress::Ask(id(2)), DeviceNamePress::Clear(id(2))] {
            assert_eq!(refused(&mut shell, press(asked)), Refusal::Busy);
        }
    }
    let (mut shell, _) = saving(1);
    assert_eq!(refused(&mut shell, save("Desk")), Refusal::Busy);
    let cancel = press(DeviceNamePress::Cancel);
    assert_eq!(refused(&mut shell, cancel), Refusal::Busy);
}

#[test]
fn cancel_closes_the_dialog_and_a_save_or_a_cancel_with_no_dialog_is_refused() {
    let mut shell = on_page();
    moved(&mut shell, press(DeviceNamePress::Ask(id(1))));
    moved(&mut shell, press(DeviceNamePress::Cancel));
    assert_eq!(shell.device_naming, DeviceNaming::Idle);
    for event in [save("Desk"), press(DeviceNamePress::Cancel)] {
        assert_eq!(refused(&mut shell, event), Refusal::Unexpected);
    }
}

#[test]
fn only_the_answer_of_the_change_that_runs_is_taken() {
    for (mut shell, running) in [saving(1), clearing()] {
        let late = named(op(9_999), Some("Late"), Ok(()));
        assert_eq!(refused(&mut shell, late), Refusal::Unexpected);
        assert_eq!(names(&shell), names(&on_page()));
        moved(&mut shell, named(running, None, Ok(())));
        let twice = named(running, Some("Late"), Ok(()));
        assert_eq!(refused(&mut shell, twice), Refusal::Unexpected);
    }
}

#[test]
fn a_page_that_is_left_keeps_the_running_call_and_drops_the_rest() {
    for leave in [page_press(Page::Privacy), user(UserEvent::SettingsClosed)] {
        let mut asking = on_page();
        moved(&mut asking, press(DeviceNamePress::Ask(id(1))));
        moved(&mut asking, leave.clone());
        assert_eq!(asking.device_naming, DeviceNaming::Idle);
        assert!(!asking.dialog_open());

        let (mut not_cleared, op) = clearing();
        let refusal = Err(DeviceNameFault::Store);
        moved(&mut not_cleared, named(op, None, refusal));
        moved(&mut not_cleared, leave.clone());
        assert_eq!(not_cleared.device_naming, DeviceNaming::Idle);

        let (mut shell, op) = clearing();
        moved(&mut shell, leave);
        let device = id(2);
        assert_eq!(shell.device_naming, DeviceNaming::Clearing { device, op });
        assert!(!shell.dialog_open());
        // The failure has no row to stand in any more.
        let mut failed = shell.clone();
        moved(&mut failed, named(op, None, refusal));
        assert_eq!(failed.device_naming, DeviceNaming::Idle);
        let effect = moved(&mut shell, named(op, None, Ok(())));
        assert_eq!(effect, ShellEffect::None);
        assert_eq!(shell.device_naming, DeviceNaming::Idle);
    }
}

#[test]
fn a_list_that_is_read_while_the_name_changes_is_read_once_more() {
    let (mut shell, change) = clearing();
    moved(&mut shell, page_press(Page::Privacy));
    let first = op_of(&moved(&mut shell, page_press(Page::Devices)));
    let effect = moved(&mut shell, named(change, None, Ok(())));
    let second = op_of(&effect);
    assert_ne!(second, first);
    // The list that was read before the change is not shown.
    let old = loaded_event(first, rows());
    assert_eq!(refused(&mut shell, old), Refusal::Unexpected);
    let device_2 = device(2, DeviceState::Active, false);
    moved(&mut shell, loaded_event(second, vec![device_2]));
    assert_eq!(names(&shell), [None]);
}

#[test]
fn a_type_that_holds_a_device_name_prints_no_name() {
    assert!(implements!(DeviceState: Debug));
    assert!(!implements!(DeviceRow: Debug));
    let devices = OwnDevices {
        rows: rows(),
        waits: Vec::new(),
    };
    let mut shell = on_page();
    let mut printed = vec![format!("{devices:?}"), format!("{:?}", shell.devices)];
    moved(&mut shell, press(DeviceNamePress::Ask(id(2))));
    printed.push(format!("{:?}", save("Laptop")));
    let effect = moved(&mut shell, save("Laptop"));
    printed.push(format!("{effect:?}"));
    let (op, ..) = change_of(effect);
    printed.push(format!("{:?}", named(op, Some("Laptop"), Ok(()))));
    printed.push(format!("{shell:?}"));
    for text in printed {
        assert!(!text.contains("Laptop"), "{text}");
    }
}
