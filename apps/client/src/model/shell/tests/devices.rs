// SPDX-License-Identifier: AGPL-3.0-only
//! The Devices page of the settings: the devices read when the page opens, the
//! answers it takes and refuses, "Try again", the rule that the device in use
//! has no Remove, and the rule that only it shows a protection level.

use super::conversation::{chatting, listed};
use super::{moved, port, refused, user};
use crate::model::shell::devices::{RemoveOffer, protection_of, remove_offer};
use crate::model::shell::{DevicesPage, Op, Page, PortAnswer, Refusal, Shell, ShellEffect};
use crate::model::shell::{ShellEvent, UserEvent};
use crate::port::chat::{ChatEvent, Direction, HistorySlice};
use crate::port::devices::{DeviceRow, DeviceState, DevicesFault};
use crate::port::doubles::chat::{device, key, line, slice};
use crate::port::first_run::Tier;

/// Every fault the page tells apart.
const FAULTS: [DevicesFault; 3] = [
    DevicesFault::Store,
    DevicesFault::Closed,
    DevicesFault::Unclassified,
];

/// Every protection level of this device.
const TIERS: [Tier; 4] = [
    Tier::Hardware,
    Tier::SystemLogin,
    Tier::PasswordOnly,
    Tier::Unrecognised,
];

/// The settings over `shell`, open on the privacy page.
fn settings_over(mut shell: Shell) -> Shell {
    moved(&mut shell, user(UserEvent::SettingsPressed));
    shell
}

/// The press that opens the page of `page`.
fn page_press(page: Page) -> ShellEvent {
    user(UserEvent::SettingsPagePressed(page))
}

/// The operation of the read that `effect` asks for.
#[track_caller]
fn op_of(effect: &ShellEffect) -> Op {
    let ShellEffect::LoadDevices { op } = effect else {
        panic!("no read of the devices in {effect:?}");
    };
    *op
}

/// The settings, opened on the Devices page: the shell, and the read.
fn devices_page() -> (Shell, Op) {
    let mut shell = settings_over(listed());
    let effect = moved(&mut shell, page_press(Page::Devices));
    (shell, op_of(&effect))
}

/// The Devices page after the read answered `answer`.
fn answered(answer: Result<Vec<DeviceRow>, DevicesFault>) -> Shell {
    let (mut shell, op) = devices_page();
    moved(&mut shell, port(PortAnswer::DevicesLoaded { op, answer }));
    shell
}

/// The answer of the read `op`.
fn loaded_event(op: Op, rows: Vec<DeviceRow>) -> ShellEvent {
    port(PortAnswer::DevicesLoaded {
        op,
        answer: Ok(rows),
    })
}

#[test]
fn the_page_is_closed_until_it_is_opened() {
    assert_eq!(Shell::new().devices, DevicesPage::Closed);
    assert_eq!(settings_over(listed()).devices, DevicesPage::Closed);
}

#[test]
fn opening_the_page_reads_the_devices_for_a_new_operation() {
    let (shell, op) = devices_page();
    assert_eq!(shell.devices, DevicesPage::Loading(op));
    assert_eq!(
        shell.settings.map(|settings| settings.page),
        Some(Page::Devices)
    );
}

#[test]
fn pressing_the_open_page_again_reads_nothing() {
    let (mut shell, op) = devices_page();
    let effect = moved(&mut shell, page_press(Page::Devices));
    assert_eq!(effect, ShellEffect::None);
    assert_eq!(shell.devices, DevicesPage::Loading(op));
}

#[test]
fn the_devices_are_read_again_each_time_the_page_is_opened_from_another() {
    let (mut shell, first) = devices_page();
    moved(
        &mut shell,
        loaded_event(first, vec![device(1, DeviceState::Active, true)]),
    );
    moved(&mut shell, page_press(Page::Privacy));
    let effect = moved(&mut shell, page_press(Page::Devices));
    let second = op_of(&effect);
    assert_ne!(second, first);
    assert_eq!(shell.devices, DevicesPage::Loading(second));
}

#[test]
fn the_account_page_reads_only_the_profile_and_leaves_the_devices_as_they_were() {
    let (mut shell, op) = devices_page();
    let effect = moved(&mut shell, page_press(Page::Account));
    assert!(matches!(effect, ShellEffect::LoadProfile { .. }));
    assert_eq!(shell.devices, DevicesPage::Loading(op));
}

#[test]
fn the_devices_the_library_lists_are_the_rows_in_its_order_with_every_state() {
    let rows = vec![
        device(1, DeviceState::Active, true),
        device(2, DeviceState::Standby, false),
        device(3, DeviceState::Revoked, false),
        device(4, DeviceState::Removed, false),
    ];
    assert_eq!(
        answered(Ok(rows.clone())).devices,
        DevicesPage::Loaded(rows)
    );
}

#[test]
fn a_list_with_no_row_of_this_device_is_shown_as_it_is() {
    let rows = vec![device(2, DeviceState::Active, false)];
    let shell = answered(Ok(rows.clone()));
    assert_eq!(shell.devices, DevicesPage::Loaded(rows));
}

#[test]
fn an_empty_list_is_a_loaded_page() {
    assert_eq!(
        answered(Ok(Vec::new())).devices,
        DevicesPage::Loaded(Vec::new())
    );
}

#[test]
fn each_fault_is_the_failed_page_with_that_fault() {
    for fault in FAULTS {
        assert_eq!(answered(Err(fault)).devices, DevicesPage::Failed(fault));
    }
}

#[test]
fn an_answer_of_an_earlier_read_is_refused_and_changes_nothing() {
    let (mut shell, first) = devices_page();
    moved(&mut shell, page_press(Page::Privacy));
    let effect = moved(&mut shell, page_press(Page::Devices));
    let second = op_of(&effect);
    let late = loaded_event(first, vec![device(1, DeviceState::Active, true)]);
    assert_eq!(refused(&mut shell, late), Refusal::Unexpected);
    assert_eq!(shell.devices, DevicesPage::Loading(second));
}

#[test]
fn an_answer_is_refused_once_the_read_was_answered() {
    let (mut shell, op) = devices_page();
    moved(&mut shell, loaded_event(op, Vec::new()));
    let again = loaded_event(op, vec![device(1, DeviceState::Active, true)]);
    assert_eq!(refused(&mut shell, again), Refusal::Unexpected);
}

#[test]
fn an_answer_is_refused_when_another_page_is_open() {
    let (mut shell, op) = devices_page();
    moved(&mut shell, page_press(Page::Privacy));
    assert_eq!(
        refused(&mut shell, loaded_event(op, Vec::new())),
        Refusal::Unexpected
    );
}

#[test]
fn an_answer_is_refused_once_the_settings_are_closed() {
    let (mut shell, op) = devices_page();
    moved(&mut shell, user(UserEvent::SettingsClosed));
    assert_eq!(
        refused(&mut shell, loaded_event(op, Vec::new())),
        Refusal::Unexpected
    );
}

#[test]
fn try_again_reads_the_devices_again_for_a_new_operation() {
    let (mut shell, first) = devices_page();
    moved(
        &mut shell,
        port(PortAnswer::DevicesLoaded {
            op: first,
            answer: Err(DevicesFault::Store),
        }),
    );
    let effect = moved(&mut shell, user(UserEvent::DevicesRetryPressed));
    let second = op_of(&effect);
    assert_ne!(second, first);
    assert_eq!(shell.devices, DevicesPage::Loading(second));
}

#[test]
fn the_answer_of_the_read_before_try_again_is_refused() {
    let (mut shell, first) = devices_page();
    moved(
        &mut shell,
        port(PortAnswer::DevicesLoaded {
            op: first,
            answer: Err(DevicesFault::Unclassified),
        }),
    );
    moved(&mut shell, user(UserEvent::DevicesRetryPressed));
    let late = loaded_event(first, Vec::new());
    assert_eq!(refused(&mut shell, late), Refusal::Unexpected);
}

#[test]
fn try_again_is_refused_unless_the_read_failed() {
    let loading = devices_page().0;
    let loaded = answered(Ok(Vec::new()));
    for mut shell in [loading, loaded] {
        let retry = user(UserEvent::DevicesRetryPressed);
        assert_eq!(refused(&mut shell, retry), Refusal::Unexpected);
    }
}

#[test]
fn try_again_is_refused_off_the_devices_page() {
    let mut shell = answered(Err(DevicesFault::Store));
    moved(&mut shell, page_press(Page::Privacy));
    let retry = user(UserEvent::DevicesRetryPressed);
    assert_eq!(refused(&mut shell, retry), Refusal::Unexpected);
    let mut closed = listed();
    assert_eq!(
        refused(&mut closed, user(UserEvent::DevicesRetryPressed)),
        Refusal::Unexpected
    );
}

#[test]
fn what_a_row_offers_about_removing_its_device_follows_one_table() {
    use DeviceState::{Active, Removed, Revoked, Standby};
    use RemoveOffer::{Nothing, Remove, UseAnother};
    let table = [
        (true, Active, UseAnother),
        (true, Standby, UseAnother),
        (true, Revoked, UseAnother),
        (true, Removed, Nothing),
        (false, Active, Remove),
        (false, Standby, Remove),
        (false, Revoked, Nothing),
        (false, Removed, Nothing),
    ];
    for (this_device, state, offer) in table {
        let row = device(1, state, this_device);
        assert_eq!(remove_offer(&row), offer, "{this_device} {state:?}");
    }
}

#[test]
fn this_device_is_the_row_the_library_marks_and_never_the_one_with_the_same_text() {
    // Two rows with the same fingerprint text: only the marked one is this
    // device, so the rule reads the mark and compares no text.
    let marked = device(1, DeviceState::Active, true);
    let same_text = device(1, DeviceState::Active, false);
    assert_eq!(marked.fingerprint, same_text.fingerprint);
    assert_eq!(remove_offer(&marked), RemoveOffer::UseAnother);
    assert_eq!(remove_offer(&same_text), RemoveOffer::Remove);
}

#[test]
fn only_the_row_of_this_device_shows_the_protection_level_of_this_device() {
    for tier in TIERS {
        let own = device(1, DeviceState::Active, true);
        let other = device(2, DeviceState::Active, false);
        assert_eq!(protection_of(&own, Some(tier)), Some(tier));
        assert_eq!(protection_of(&other, Some(tier)), None);
    }
}

#[test]
fn a_level_that_is_not_known_is_shown_on_no_row() {
    assert_eq!(
        protection_of(&device(1, DeviceState::Active, true), None),
        None
    );
}

// ---- two or more active devices, for the conversations --------------------

/// A page with one message.
fn one_line() -> HistorySlice {
    slice(vec![line(1, Direction::Received, "hola", 0)])
}

/// A shell whose conversation with `byte` just read its first page, and the
/// read of the devices that follows it.
fn opened_chat(mut shell: Shell, byte: u8) -> (Shell, Op) {
    moved(&mut shell, user(UserEvent::ChatPressed(key(byte))));
    let effect = moved(
        &mut shell,
        port(PortAnswer::PageLoaded {
            with: key(byte),
            older: None,
            answer: Ok(one_line()),
        }),
    );
    (shell, op_of(&effect))
}

/// The answer `answer` of the read `op`.
fn answer_event(op: Op, answer: Result<Vec<DeviceRow>, DevicesFault>) -> ShellEvent {
    port(PortAnswer::DevicesLoaded { op, answer })
}

/// This device and one more in `state`.
fn with_another(state: DeviceState) -> Vec<DeviceRow> {
    vec![
        device(1, DeviceState::Active, true),
        device(2, state, false),
    ]
}

#[test]
fn a_conversation_that_opens_reads_the_devices_once_after_its_first_page() {
    let (mut shell, _) = opened_chat(listed(), 1);
    // The page of a message that arrives later reads no device.
    moved(
        &mut shell,
        ShellEvent::Runtime(ChatEvent::Received { from: key(1) }),
    );
    let effect = moved(
        &mut shell,
        port(PortAnswer::PageLoaded {
            with: key(1),
            older: None,
            answer: Ok(one_line()),
        }),
    );
    assert_eq!(effect, ShellEffect::LoadChats { keep: 0 });
}

#[test]
fn only_two_or_more_active_devices_are_several() {
    let cases = [
        (vec![], false),
        (vec![device(1, DeviceState::Active, true)], false),
        (with_another(DeviceState::Active), true),
        (with_another(DeviceState::Standby), false),
        (with_another(DeviceState::Revoked), false),
        (with_another(DeviceState::Removed), false),
        (
            vec![
                device(1, DeviceState::Active, true),
                device(2, DeviceState::Active, false),
                device(3, DeviceState::Active, false),
            ],
            true,
        ),
        (
            vec![
                device(1, DeviceState::Active, true),
                device(2, DeviceState::Revoked, false),
                device(3, DeviceState::Active, false),
            ],
            true,
        ),
    ];
    for (rows, several) in cases {
        let (mut shell, op) = opened_chat(listed(), 1);
        assert!(!shell.active_devices.several());
        moved(&mut shell, answer_event(op, Ok(rows.clone())));
        assert_eq!(shell.active_devices.several(), several, "{rows:?}");
        // The read was for the conversation: the page of the settings waits
        // for nothing and shows nothing.
        assert_eq!(shell.devices, DevicesPage::Closed);
    }
}

#[test]
fn a_list_that_cannot_be_read_claims_no_other_device_also_after_one_that_did() {
    for fault in FAULTS {
        let (mut shell, op) = opened_chat(listed(), 1);
        moved(
            &mut shell,
            answer_event(op, Ok(with_another(DeviceState::Active))),
        );
        assert!(shell.active_devices.several());
        let (mut shell, op) = opened_chat(shell, 2);
        moved(&mut shell, answer_event(op, Err(fault)));
        assert!(!shell.active_devices.several(), "{fault:?}");
    }
}

#[test]
fn the_answer_of_an_earlier_conversation_is_refused_once_a_newer_one_is_awaited() {
    let (shell, first) = opened_chat(listed(), 1);
    let (mut shell, second) = opened_chat(shell, 2);
    let several = || Ok(with_another(DeviceState::Active));
    assert_eq!(
        refused(&mut shell, answer_event(first, several())),
        Refusal::Unexpected
    );
    moved(&mut shell, answer_event(second, several()));
    assert!(shell.active_devices.several());
}

#[test]
fn the_devices_page_tells_the_conversations_what_it_read() {
    let chat = chatting(listed(), 1, slice(vec![]));
    let mut shell = settings_over(chat);
    let effect = moved(&mut shell, page_press(Page::Devices));
    let several = with_another(DeviceState::Active);
    moved(&mut shell, loaded_event(op_of(&effect), several));
    assert!(shell.active_devices.several());
}
