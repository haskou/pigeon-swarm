// SPDX-License-Identifier: AGPL-3.0-only
//! The Devices page of the settings: every state of the read, the rows of the
//! devices with their chips, the rule that the device in use has no Remove and
//! shows the protection level, and what each control does.

use super::history::{loaded, settings_page, space};
use super::variants::DEVICES_FAULTS;
use super::wiring::assert_does_nothing;
use super::{Run, held, open_with_two};
use crate::model::shell::{DevicesPage, KeepPage, Op, Page, Shell};
use crate::port::devices::{DeviceRow, DeviceState, DevicesFault};
use crate::port::doubles::chat::{ChatCall, ChatScript, device};
use crate::port::first_run::Tier;
use crate::screens::shell::handlers::ShellControl;

/// Every protection level of this device, with the words the first run gives
/// it.
const TIERS: [(Tier, &str); 4] = [
    (Tier::Hardware, "Hardware key and password"),
    (Tier::SystemLogin, "System login"),
    (Tier::PasswordOnly, "Password only"),
    (Tier::Unrecognised, "Not known"),
];

/// The rows of a list that shows every state: this device first.
fn every_state_of_a_device() -> Vec<DeviceRow> {
    vec![
        device(1, DeviceState::Active, true),
        device(2, DeviceState::Active, false),
        device(3, DeviceState::Standby, false),
        device(4, DeviceState::Revoked, false),
        device(5, DeviceState::Removed, false),
    ]
}

/// The shell on the Devices page showing `devices`.
fn at(devices: DevicesPage) -> Shell {
    let settings = KeepPage {
        page: Page::Devices,
        ..loaded(space(40, None))
    };
    Shell {
        devices,
        ..settings_page(settings)
    }
}

/// The html of the Devices page showing `rows`, on a device protected at
/// `tier`.
fn html_of(rows: Vec<DeviceRow>, tier: Option<Tier>) -> String {
    Run::with(at(DevicesPage::Loaded(rows)), held(), tier).html()
}

/// The states of this page, by name.
pub(super) fn states() -> Vec<(String, Shell)> {
    let mut states = vec![
        (
            "devices loading".to_owned(),
            at(DevicesPage::Loading(Op::new(1))),
        ),
        (
            "devices empty".to_owned(),
            at(DevicesPage::Loaded(Vec::new())),
        ),
        (
            "devices listed".to_owned(),
            at(DevicesPage::Loaded(every_state_of_a_device())),
        ),
        (
            "devices none is this one".to_owned(),
            at(DevicesPage::Loaded(vec![device(
                2,
                DeviceState::Active,
                false,
            )])),
        ),
    ];
    for &fault in DEVICES_FAULTS {
        states.push((format!("devices {fault:?}"), at(DevicesPage::Failed(fault))));
    }
    states
}

/// The rows of `html` as the page draws them, one string each.
fn rows_of(html: &str) -> Vec<&str> {
    html.split("<li class=\"device-row\">")
        .skip(1)
        .map(|rest| rest.split("</li>").next().unwrap_or_default())
        .collect()
}

#[test]
fn the_page_has_its_intro_the_link_marker_and_the_notice_marker() {
    let html = html_of(every_state_of_a_device(), Some(Tier::SystemLogin));
    assert!(
        html.contains("These devices can use your account."),
        "{html}"
    );
    assert!(html.contains(">Link a device<"), "{html}");
    assert!(
        html.contains("Not built yet: Linking a new device"),
        "{html}"
    );
    assert!(
        html.contains("Not built yet: The notice that a new device was linked"),
        "{html}"
    );
}

#[test]
fn each_device_is_a_row_with_its_fingerprint_and_no_invented_name_or_date() {
    let html = html_of(every_state_of_a_device(), Some(Tier::SystemLogin));
    let rows = rows_of(&html);
    assert_eq!(rows.len(), 5, "{html}");
    for (number, row) in rows.iter().enumerate() {
        let digit = number + 1;
        let group = digit.to_string().repeat(4);
        let fingerprint = format!("{group}-{group}-{group}-{group}");
        assert!(row.contains(&fingerprint), "{row}");
    }
    for invented in ["Added", "Last active", "Linked"] {
        assert!(!html.contains(invented), "{invented} in {html}");
    }
}

#[test]
fn the_fingerprint_is_read_by_a_screen_reader_one_character_at_a_time_and_on_focus_only() {
    let html = html_of(vec![device(1, DeviceState::Active, true)], None);
    assert!(
        html.contains(
            "aria-label=\"Fingerprint: one, one, one, one; one, one, one, one; one, one, one, one; one, one, one, one\""
        ),
        "{html}"
    );
    assert!(!html.contains("aria-live"), "{html}");
}

#[test]
fn the_row_of_this_device_is_marked_by_the_mark_of_the_library_only() {
    let html = html_of(every_state_of_a_device(), Some(Tier::SystemLogin));
    let marked: Vec<bool> = rows_of(&html)
        .iter()
        .map(|row| row.contains(">This device<"))
        .collect();
    assert_eq!(marked, [true, false, false, false, false], "{html}");
}

#[test]
fn a_list_with_no_row_of_this_device_shows_the_rows_and_no_mark() {
    let html = html_of(
        vec![
            device(2, DeviceState::Active, false),
            device(3, DeviceState::Standby, false),
        ],
        Some(Tier::Hardware),
    );
    assert_eq!(rows_of(&html).len(), 2, "{html}");
    assert!(!html.contains(">This device<"), "{html}");
    for (_, label) in TIERS {
        assert!(!html.contains(label), "{label} in {html}");
    }
}

#[test]
fn the_row_of_this_device_shows_the_protection_level_of_each_tier_and_no_other_row_does() {
    for (tier, label) in TIERS {
        let html = html_of(every_state_of_a_device(), Some(tier));
        let rows = rows_of(&html);
        assert!(rows[0].contains(label), "{label}: {}", rows[0]);
        for row in &rows[1..] {
            for (_, other) in TIERS {
                assert!(!row.contains(other), "{other} on another row: {row}");
            }
        }
    }
}

#[test]
fn a_device_that_is_not_active_says_its_state_and_an_active_one_says_none() {
    let html = html_of(every_state_of_a_device(), None);
    let rows = rows_of(&html);
    let said: Vec<Vec<&str>> = rows
        .iter()
        .map(|row| {
            ["Standby", "Revoked", "Removed"]
                .into_iter()
                .filter(|state| row.contains(&format!(">{state}<")))
                .collect()
        })
        .collect();
    assert_eq!(
        said,
        [
            vec![],
            vec![],
            vec!["Standby"],
            vec!["Revoked"],
            vec!["Removed"]
        ],
        "{html}"
    );
}

#[test]
fn the_row_of_this_device_has_no_remove_and_points_to_another_device() {
    let html = html_of(every_state_of_a_device(), Some(Tier::SystemLogin));
    let rows = rows_of(&html);
    let own = rows[0];
    assert!(!own.contains("shell-devices-remove"), "{own}");
    assert!(!own.contains(">Remove<"), "{own}");
    assert!(!own.contains("Not built yet: Removing a device"), "{own}");
    assert!(
        own.contains("To remove this device, use another linked device."),
        "{own}"
    );
}

#[test]
fn a_this_device_row_that_is_removed_has_no_remove_and_no_line_to_use_another_device() {
    let html = html_of(vec![device(1, DeviceState::Removed, true)], None);
    assert!(html.contains(">Removed<"), "{html}");
    for text in [
        "form=\"shell-devices-remove\"",
        ">Remove<",
        "Not built yet: Removing a device",
        "To remove this device",
    ] {
        assert!(!html.contains(text), "{text} in {html}");
    }
}

#[test]
fn only_an_active_or_standby_other_device_holds_the_remove_control_and_its_marker() {
    let html = html_of(every_state_of_a_device(), Some(Tier::SystemLogin));
    // Rows: this device (Active), Active, Standby, Revoked, Removed.
    let holds: Vec<bool> = rows_of(&html)
        .iter()
        .map(|row| row.contains("form=\"shell-devices-remove\""))
        .collect();
    assert_eq!(holds, [false, true, true, false, false], "{html}");
    for (number, row) in rows_of(&html).iter().enumerate() {
        let remove = holds[number];
        assert_eq!(row.contains(">Remove<"), remove, "{row}");
        assert_eq!(
            row.contains("Not built yet: Removing a device"),
            remove,
            "{row}"
        );
        assert!(
            !row.contains("To remove this device") || number == 0,
            "{row}"
        );
    }
}

#[test]
fn a_page_that_is_read_says_so_and_a_list_with_nothing_says_that() {
    let loading = Run::at(at(DevicesPage::Loading(Op::new(1)))).html();
    assert!(loading.contains("Reading your devices"), "{loading}");
    assert!(rows_of(&loading).is_empty(), "{loading}");
    let empty = Run::at(at(DevicesPage::Loaded(Vec::new()))).html();
    assert!(
        empty.contains("No devices are listed for your account on this device yet."),
        "{empty}"
    );
}

#[test]
fn a_read_that_failed_has_its_notice_and_try_again() {
    for &fault in DEVICES_FAULTS {
        let html = Run::at(at(DevicesPage::Failed(fault))).html();
        assert!(html.contains("class=\"note"), "{fault:?}: {html}");
        assert!(html.contains(">Try again<"), "{fault:?}: {html}");
        assert!(rows_of(&html).is_empty(), "{fault:?}: {html}");
    }
}

#[test]
fn the_page_reads_the_devices_when_it_opens_and_draws_them() {
    let script = ChatScript {
        devices: Ok(every_state_of_a_device()),
        ..held()
    };
    let mut run = Run::with(
        settings_page(loaded(space(40, None))),
        script,
        Some(Tier::SystemLogin),
    );
    assert!(run.press(ShellControl::PageDevices));
    assert_eq!(
        run.chat.calls(),
        [ChatCall::NextEvent, ChatCall::OwnDevices]
    );
    assert_eq!(
        run.model().devices,
        DevicesPage::Loaded(every_state_of_a_device())
    );
    assert_eq!(rows_of(&run.html()).len(), 5, "{}", run.html());
}

#[test]
fn try_again_reads_the_devices_once_more_and_the_list_replaces_the_notice() {
    let mut run = Run::at(at(DevicesPage::Failed(DevicesFault::Store)));
    run.chat.rewrite(|script| {
        script.devices = Ok(vec![device(1, DeviceState::Active, true)]);
    });
    assert!(run.press(ShellControl::DevicesRetry));
    assert_eq!(
        run.chat.calls(),
        [ChatCall::NextEvent, ChatCall::OwnDevices]
    );
    let html = run.html();
    assert_eq!(rows_of(&html).len(), 1, "{html}");
    assert!(!html.contains("Try again"), "{html}");
}

#[test]
fn a_read_that_fails_again_shows_the_new_fault() {
    let mut run = Run::at(at(DevicesPage::Failed(DevicesFault::Unclassified)));
    run.chat.rewrite(|script| {
        script.devices = Err(DevicesFault::Store);
    });
    assert!(run.press(ShellControl::DevicesRetry));
    assert_eq!(
        run.model().devices,
        DevicesPage::Failed(DevicesFault::Store)
    );
}

#[test]
fn the_markers_of_the_page_do_nothing() {
    let mut run = Run::at(at(DevicesPage::Loaded(every_state_of_a_device())));
    assert_does_nothing(&mut run, ShellControl::LinkDevice);
    assert_does_nothing(&mut run, ShellControl::RemoveDevice);
}

#[test]
fn nothing_is_asked_of_the_port_for_a_list_that_is_already_shown() {
    let mut run = Run::at(at(DevicesPage::Loaded(every_state_of_a_device())));
    assert!(run.press(ShellControl::PageDevices));
    assert_eq!(run.chat.calls(), [ChatCall::NextEvent]);
}

#[test]
fn the_shell_without_the_page_open_draws_no_row() {
    let html = Run::at(open_with_two()).html();
    assert!(!html.contains("device-row"), "{html}");
}
