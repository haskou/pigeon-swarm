// SPDX-License-Identifier: AGPL-3.0-only
//! The name of an own device in a page: the row and its buttons, the dialog that
//! says which device it names, who sees the name, and what shows after each
//! call.

use super::devices::{at, every_state_of_a_device, rows_of, shown};
use super::variants::DEVICE_NAME_FAULTS;
use super::{Run, changed, held, say};
use crate::model::shell::strings::alias::NamePlaced;
use crate::model::shell::strings::device_name::{remove_fault, save_fault};
use crate::model::shell::{DeviceNamePress, DeviceNaming, DevicesPage, Op, Shell};
use crate::port::chat::NameFault;
use crate::port::devices::{DeviceNameFault, DeviceRow, DeviceState, OwnDeviceId};
use crate::port::doubles::chat::{ChatCall, ChatScript, device, named_device};
use crate::port::first_run::Tier;
use crate::screens::shell::handlers::{
    DevicesPress, FieldForm, ShellControl, clear_device_name_form, device_name_form,
};
use crate::test_probes::{
    DIRECTION_CONTROLS, assert_name_shows_text, declarations, escaped, rule_body,
};
use crate::text::Language;
use crate::text::shell::device_name as key;

/// Who sees a name, in English and in Spanish.
const STAYS: [(Language, &str); 2] = [
    (
        Language::ENGLISH,
        "Only the device you are using now keeps a name you give. Your other devices and your contacts do not see it.",
    ),
    (
        Language::SPANISH,
        "Solo el dispositivo que usas ahora guarda el nombre que pongas. Tus otros dispositivos y tus contactos no lo ven.",
    ),
];

/// The number of the device `digit` of the double.
const fn id(digit: u64) -> OwnDeviceId {
    OwnDeviceId::new(digit)
}

/// The fingerprint of the device `digit` of the double.
fn fingerprint(digit: usize) -> String {
    [digit.to_string().repeat(4).as_str(); 4].join("-")
}

/// This device with no name, and another one with the name `name`.
fn two(name: &str) -> Vec<DeviceRow> {
    vec![
        device(1, DeviceState::Active, true),
        named_device(device(2, DeviceState::Active, false), name),
    ]
}

/// The page that shows `rows`, with the change of a name in the state `naming`.
fn naming(rows: Vec<DeviceRow>, naming: DeviceNaming) -> Shell {
    changed(at(shown(rows)), |shell| shell.device_naming = naming)
}

/// The dialog of the device 2, whose last save failed with `fault`.
const fn asks(fault: Option<DeviceNameFault>) -> DeviceNaming {
    DeviceNaming::Asking {
        device: id(2),
        fault,
    }
}

/// The dialog over the page, open for a device with a name.
pub(super) fn asking() -> Shell {
    naming(two("Laptop"), asks(None))
}

/// The dialog of a device with the name `name`: before its call, while the call
/// runs, and after it failed.
pub(super) fn stages(name: &str) -> [Shell; 3] {
    let saving = DeviceNaming::Saving {
        device: id(2),
        op: Op::new(0),
    };
    [asks(None), saving, asks(Some(DeviceNameFault::Store))].map(|state| naming(two(name), state))
}

/// The states of the names on the page, by name.
pub(super) fn states() -> Vec<(String, Shell)> {
    let clearing = DeviceNaming::Clearing {
        device: id(2),
        op: Op::new(0),
    };
    let mut states = vec![
        (
            "devices named".to_owned(),
            naming(two("Laptop"), DeviceNaming::Idle),
        ),
        (
            "devices name removed".to_owned(),
            naming(two("Laptop"), clearing),
        ),
    ];
    for (place, shell) in stages("Laptop").into_iter().enumerate() {
        states.push((format!("devices name dialog {place}"), shell));
    }
    for &fault in DEVICE_NAME_FAULTS {
        let refused = asks(Some(fault));
        let kept = DeviceNaming::NotCleared {
            device: id(2),
            fault,
        };
        states.push((
            format!("devices name {fault:?}"),
            naming(two("Laptop"), refused),
        ));
        states.push((
            format!("devices name kept {fault:?}"),
            naming(two("Laptop"), kept),
        ));
    }
    states
}

/// The page of `rows`, whose port answers a change of a name with `answer`.
fn run_with(rows: Vec<DeviceRow>, answer: Result<(), DeviceNameFault>) -> Run {
    let script = ChatScript {
        device_name: answer,
        ..held()
    };
    Run::with(at(shown(rows)), script, Some(Tier::SystemLogin))
}

/// Presses "Give a name" or "Change name" on the row `place`.
fn ask(run: &mut Run, place: usize) -> bool {
    run.page.submit(&device_name_form(place), &[])
}

/// Presses "Remove name" on the row `place`.
fn clear(run: &mut Run, place: usize) -> bool {
    run.page.submit(&clear_device_name_form(place), &[])
}

/// Submits the dialog with `typed`.
fn save(run: &mut Run, typed: &str) -> bool {
    let form = FieldForm::DeviceName;
    run.page.submit(form.form(), &[(form.field(), typed)])
}

/// The changes the double saw.
fn changes(run: &Run) -> Vec<(OwnDeviceId, Option<String>)> {
    run.chat
        .calls()
        .into_iter()
        .filter_map(|call| match call {
            ChatCall::NameOwnDevice(device, name) => {
                Some((device, name.map(|name| name.as_text().to_owned())))
            }
            _ => None,
        })
        .collect()
}

/// The dialog in `html`.
#[track_caller]
fn dialog(html: &str) -> &str {
    let (_, dialog) = html.split_once("role=\"dialog\"").expect("a dialog");
    dialog
}

/// How a name is drawn.
fn drawn(name: &str) -> String {
    format!("<p class=\"who-name two-lines\"><bdi>{name}</bdi></p>")
}

/// The opening tag of the button in the form `form`.
#[track_caller]
fn button_in<'a>(html: &'a str, form: &str) -> &'a str {
    let (_, tail) = html
        .split_once(&format!("id=\"{form}\""))
        .unwrap_or_else(|| panic!("no {form} in {html}"));
    let (_, button) = tail.split_once("<button").expect("a button");
    button.split('>').next().unwrap_or_default()
}

#[test]
fn a_name_is_given_to_this_device_and_to_another_and_each_row_shows_its_own() {
    let mut run = run_with(every_state_of_a_device(), Ok(()));
    for (place, typed) in [(0, "  My desk "), (1, "Laptop"), (4, "Old phone")] {
        assert!(ask(&mut run, place));
        assert!(dialog(&run.html()).contains(&fingerprint(place + 1)));
        assert!(save(&mut run, typed));
        assert!(!run.model().dialog_open());
    }
    let change = |digit, name: &str| (id(digit), Some(name.to_owned()));
    let wanted = [
        change(1, "My desk"),
        change(2, "Laptop"),
        change(5, "Old phone"),
    ];
    assert_eq!(changes(&run), wanted);
    let html = run.html();
    let names = [
        Some("My desk"),
        Some("Laptop"),
        None,
        None,
        Some("Old phone"),
    ];
    for ((place, row), name) in rows_of(&html).into_iter().enumerate().zip(names) {
        // What tells the device apart without a name is there with one too.
        assert!(row.contains(&fingerprint(place + 1)), "{row}");
        assert_eq!(row.contains("who-name"), name.is_some(), "{row}");
        assert!(name.is_none_or(|name| row.contains(&drawn(name))), "{row}");
    }
    assert!(rows_of(&html)[0].contains(">This device<"), "{html}");
    assert!(rows_of(&html)[4].contains(">Removed<"), "{html}");
}

#[test]
fn a_name_is_changed_from_the_one_the_field_starts_with() {
    let mut run = run_with(two("Laptop"), Ok(()));
    assert!(ask(&mut run, 1));
    let html = run.html();
    let (_, field) = dialog(&html).split_once("<input").expect("a field");
    let field = field.split('>').next().unwrap_or_default();
    assert!(field.contains("value=\"Laptop\""), "{field}");
    assert!(field.contains("autofocus"), "{field}");
    assert!(save(&mut run, "Travel laptop"));
    let html = run.html();
    assert!(
        rows_of(&html)[1].contains(&drawn("Travel laptop")),
        "{html}"
    );
    assert!(!html.contains("<bdi>Laptop</bdi>"), "{html}");
}

#[test]
fn a_name_is_removed_at_once_and_only_a_row_with_a_name_offers_it() {
    let mut run = run_with(two("Laptop"), Ok(()));
    let html = run.html();
    let rows = rows_of(&html);
    assert!(rows[0].contains(">Give a name<"), "{html}");
    assert!(!rows[0].contains(">Remove name<"), "{html}");
    assert!(rows[1].contains(">Change name<"), "{html}");
    assert!(rows[1].contains(">Remove name<"), "{html}");
    assert!(clear(&mut run, 1));
    assert_eq!(changes(&run), [(id(2), None)]);
    let html = run.html();
    assert!(!html.contains("role=\"dialog\""), "{html}");
    assert!(!html.contains("Laptop"), "{html}");
    assert!(rows_of(&html)[1].contains(&fingerprint(2)), "{html}");
    assert!(rows_of(&html)[1].contains(">Give a name<"), "{html}");
}

#[test]
fn cancel_saves_nothing_and_gives_the_focus_back_to_the_button_of_that_row_only() {
    let mut run = run_with(two("Laptop"), Ok(()));
    assert!(ask(&mut run, 1));
    run.page.redraw();
    assert!(run.press(ShellControl::Devices(DevicesPress::Name(
        DeviceNamePress::Cancel
    ))));
    run.page.redraw();
    let html = run.html();
    assert!(!html.contains("role=\"dialog\""), "{html}");
    assert_eq!(changes(&run), []);
    let own = button_in(&html, &device_name_form(0));
    assert!(!own.contains("autofocus=true"), "{own}");
    let other = button_in(&html, &device_name_form(1));
    assert!(other.contains("autofocus=true"), "{other}");
}

#[test]
fn the_page_and_the_dialog_say_that_nobody_else_sees_the_name() {
    for (language, text) in STAYS {
        let page = Run::speaking(at(shown(every_state_of_a_device())), language).html();
        let paragraph = format!("<p class=\"settings-card-text\">{text}</p>");
        assert_eq!(page.matches(&paragraph).count(), 1, "{page}");
        assert!(page.find(&paragraph) < page.find("device-list"), "{page}");
        let html = Run::speaking(asking(), language).html();
        assert!(dialog(&html).contains(text), "{html}");
    }
}

#[test]
fn a_refused_name_says_why_in_the_dialog_and_the_name_stays_as_it_was() {
    for &fault in DEVICE_NAME_FAULTS {
        let mut run = run_with(two("Laptop"), Err(fault));
        assert!(ask(&mut run, 1));
        assert!(save(&mut run, "Travel laptop"));
        let html = run.html();
        let dialog = dialog(&html);
        match save_fault(fault) {
            NamePlaced::Help(help) => {
                assert!(dialog.contains(&escaped(&say(help))), "{fault:?}: {html}");
                assert!(dialog.contains("field error"), "{fault:?}: {html}");
            }
            NamePlaced::Note(notice) => {
                let (_, note) = dialog
                    .split_once("class=\"asked-again\"")
                    .unwrap_or_else(|| panic!("no note: {fault:?}: {html}"));
                for text in [notice.title, notice.text] {
                    assert!(note.contains(&escaped(&say(text))), "{fault:?}: {html}");
                }
            }
        }
        assert!(rows_of(&html)[1].contains(&drawn("Laptop")), "{html}");
        assert_eq!(run.model().device_naming, asks(Some(fault)));
    }
}

#[test]
fn a_refused_name_stays_in_its_field() {
    // The page writes the value of the field when the dialog opens. After that
    // no draw writes it again, so what the person typed is still there.
    let mut run = run_with(
        two("Laptop"),
        Err(DeviceNameFault::Text(NameFault::TooLong)),
    );
    assert!(ask(&mut run, 1));
    let field = |html: &str| {
        let (_, tail) = dialog(html).split_once("<input").expect("a field");
        let tag = tail.split('>').next().unwrap_or_default();
        let (_, value) = tag.split_once("value=\"").expect("a value");
        value.split('"').next().map(str::to_owned)
    };
    let before = field(&run.html());
    assert!(save(&mut run, "A name that is refused"));
    assert_eq!(field(&run.html()), before);
    assert!(run.model().dialog_open());
}

#[test]
fn a_text_with_nothing_in_it_makes_no_call() {
    let mut run = run_with(two("Laptop"), Ok(()));
    assert!(ask(&mut run, 1));
    assert!(save(&mut run, "   "));
    assert_eq!(changes(&run), []);
    let html = run.html();
    assert!(dialog(&html).contains(&say(key::EMPTY_HELP)), "{html}");
}

#[test]
fn a_removal_that_fails_keeps_the_name_and_says_why_in_that_row() {
    for &fault in DEVICE_NAME_FAULTS {
        let mut run = run_with(two("Laptop"), Err(fault));
        assert!(clear(&mut run, 1));
        let html = run.html();
        let rows = rows_of(&html);
        let notice = remove_fault(fault);
        // The page scrolls to this element, as the dialog does to its own.
        let (_, note) = rows[1]
            .split_once("<div class=\"asked-again\"><div class=\"note")
            .unwrap_or_else(|| panic!("no note: {fault:?}: {html}"));
        for text in [notice.title, notice.text] {
            let text = escaped(&say(text));
            assert!(note.contains(&text), "{fault:?}: {html}");
            assert!(!rows[0].contains(&text), "{fault:?}: {html}");
        }
        assert!(rows[1].contains(&drawn("Laptop")), "{html}");
        assert!(rows[1].contains(">Remove name<"), "{html}");
    }
}

#[test]
fn while_a_name_is_removed_its_button_is_off_and_names_what_takes_the_focus() {
    let clearing = DeviceNaming::Clearing {
        device: id(2),
        op: Op::new(0),
    };
    let html = Run::at(naming(two("Laptop"), clearing)).html();
    let button = button_in(&html, &clear_device_name_form(1));
    assert!(button.contains("disabled=true"), "{button}");
    assert!(
        button.contains("data-focus-after=\"shell-device-1\""),
        "{button}"
    );
    assert!(html.contains("id=\"shell-device-1\""), "{html}");
}

#[test]
fn a_name_shows_a_payload_as_text_in_the_row_and_in_the_dialog() {
    let states = [
        DeviceNaming::Idle,
        asks(None),
        asks(Some(DeviceNameFault::Store)),
        DeviceNaming::NotCleared {
            device: id(2),
            fault: DeviceNameFault::Store,
        },
    ];
    for state in states {
        assert_name_shows_text(|payload| Run::at(naming(two(payload), state)).html());
    }
}

#[test]
fn the_row_and_the_dialog_draw_a_name_isolated_with_no_direction_control() {
    let typed: String = DIRECTION_CONTROLS
        .iter()
        .flat_map(|&control| [control, 'x'])
        .collect();
    let clean = "x".repeat(DIRECTION_CONTROLS.len());
    let html = Run::at(naming(two(&typed), asks(None))).html();
    assert!(rows_of(&html)[1].contains(&drawn(&clean)), "{html}");
    assert!(dialog(&html).contains(&drawn(&clean)), "{html}");
    // The field holds the text as it was given, so that a save with no change
    // changes nothing; its value turns no word outside it. Nothing else on the
    // page has a direction control.
    let field = format!("value=\"{typed}\"");
    assert_eq!(html.matches(&field).count(), 1, "{html}");
    let rest = html.replace(&field, "");
    assert!(!rest.contains(DIRECTION_CONTROLS), "{html}");
}

#[test]
fn a_long_name_is_cut_to_two_lines_and_pushes_nothing_out() {
    let long = "W".repeat(128);
    let html = Run::at(naming(two(&long), asks(None))).html();
    assert!(rows_of(&html)[1].contains(&drawn(&long)), "{html}");
    assert!(dialog(&html).contains(&drawn(&long)), "{html}");
    let sheet = include_str!("../../../../assets/app.css");
    let rule = rule_body(sheet, ".device-who").unwrap_or_default();
    let declared = declarations(&rule);
    assert!(
        declared.contains(&"overflow-wrap: anywhere".to_owned()),
        "{rule}"
    );
}

#[test]
fn a_device_with_no_chip_has_no_line_of_chips_in_the_row_and_in_the_dialog() {
    const LINE: &str = "class=\"device-chips\"";
    for (state, chips) in [(DeviceState::Active, false), (DeviceState::Standby, true)] {
        let rows = vec![
            device(1, DeviceState::Active, true),
            named_device(device(2, state, false), "Laptop"),
        ];
        let html = Run::at(naming(rows, asks(None))).html();
        assert!(rows_of(&html)[0].contains(LINE), "{html}");
        assert_eq!(rows_of(&html)[1].contains(LINE), chips, "{html}");
        assert_eq!(dialog(&html).contains(LINE), chips, "{html}");
    }
}

#[test]
fn two_devices_with_the_same_name_are_told_apart_in_the_list_and_in_the_dialog() {
    let rows = || {
        vec![
            named_device(device(1, DeviceState::Active, true), "Laptop"),
            named_device(device(2, DeviceState::Standby, false), "Laptop"),
        ]
    };
    let mut run = run_with(rows(), Ok(()));
    let html = run.html();
    for (place, row) in rows_of(&html).into_iter().enumerate() {
        assert!(row.contains(&drawn("Laptop")), "{row}");
        assert!(row.contains(&fingerprint(place + 1)), "{row}");
        assert!(!row.contains(&fingerprint(2 - place)), "{row}");
        // The words of the buttons are the same: the fingerprint describes them.
        let described = format!("aria-describedby=\"shell-device-{place}\"");
        for form in [device_name_form(place), clear_device_name_form(place)] {
            assert!(button_in(row, &form).contains(&described), "{row}");
        }
    }
    // The dialog says the name with what the library knows of that one device.
    assert!(ask(&mut run, 1));
    let html = run.html();
    let dialog = dialog(&html);
    assert!(dialog.contains(&drawn("Laptop")), "{html}");
    assert!(dialog.contains(&fingerprint(2)), "{html}");
    assert!(!dialog.contains(&fingerprint(1)), "{html}");
    assert!(dialog.contains(">Standby<"), "{html}");
    assert!(!dialog.contains(">This device<"), "{html}");
    assert!(save(&mut run, "Phone"));
    assert_eq!(changes(&run), [(id(2), Some("Phone".to_owned()))]);
    let html = run.html();
    assert!(rows_of(&html)[0].contains(&drawn("Laptop")), "{html}");
    assert!(rows_of(&html)[1].contains(&drawn("Phone")), "{html}");
}

#[test]
fn a_name_that_looks_like_a_fingerprint_stands_over_the_labelled_fingerprint_of_its_device() {
    let label = "<span class=\"who-label\" aria-hidden=\"true\">";
    for (language, word) in [
        (Language::ENGLISH, "Fingerprint"),
        (Language::SPANISH, "Huella"),
    ] {
        let html = Run::speaking(naming(two(&fingerprint(1)), asks(None)), language).html();
        for place in [rows_of(&html)[1], dialog(&html)] {
            let (_, after) = place.split_once(&drawn(&fingerprint(1))).expect("the name");
            let (_, after) = after
                .split_once(&format!("{label}{word}</span>"))
                .unwrap_or_else(|| panic!("no label: {place}"));
            let (shown, _) = after.split_once("</span>").expect("the fingerprint");
            assert!(shown.ends_with(&format!(">{}", fingerprint(2))), "{place}");
            assert!(!shown.contains(&fingerprint(1)), "{place}");
        }
        // With no name there is nothing to take for the fingerprint.
        assert!(!rows_of(&html)[0].contains("who-label"), "{html}");
    }
}

#[test]
fn a_name_stands_only_in_its_own_element_and_in_the_field() {
    // No title, button, label, description or status region holds a name.
    let mut shells: Vec<Shell> = stages("Zyzzyva").into();
    shells.push(naming(
        two("Zyzzyva"),
        DeviceNaming::NotCleared {
            device: id(2),
            fault: DeviceNameFault::Store,
        },
    ));
    for shell in shells {
        let html = Run::at(shell).html();
        let rest = html
            .replace(&drawn("Zyzzyva"), "")
            .replace("value=\"Zyzzyva\"", "");
        assert!(!rest.contains("Zyzzyva"), "{html}");
    }
}

#[test]
fn no_name_is_left_on_the_page_once_the_devices_are_not_listed() {
    let mut shell = asking();
    shell.devices = DevicesPage::Loading(Op::new(1));
    let html = Run::at(shell).html();
    assert!(!html.contains("Laptop"), "{html}");
    assert!(!html.contains("role=\"dialog\""), "{html}");
}
