// SPDX-License-Identifier: AGPL-3.0-only
//! The Devices page of the settings: every state of the read, the rows of the
//! devices with their chips, the rule that the device in use has no Remove and
//! shows the protection level, the text above the list while the removal of a
//! device is not finished, and what each control does.

use super::history::{loaded, settings_page, space};
use super::variants::{DEVICES_FAULTS, REMOVAL_WAITS};
use super::wiring::assert_does_nothing;
use super::{Run, changed, held, open_with_two};
use crate::model::shell::{DevicesPage, KeepPage, Op, Page, Shell, ShellEvent};
use crate::port::chat::ChatEvent;
use crate::port::devices::{DeviceRow, DeviceState, DevicesFault, OwnDevices, RemovalWait};
use crate::port::doubles::chat::{ChatCall, ChatScript, device, own_devices};
use crate::port::first_run::Tier;
use crate::screens::shell::handlers::{DevicesPress, ShellControl};
use crate::text::Language;

/// Every protection level of this device, with the words the first run gives
/// it.
const TIERS: [(Tier, &str); 4] = [
    (Tier::Hardware, "Hardware key and password"),
    (Tier::SystemLogin, "System login"),
    (Tier::PasswordOnly, "Password only"),
    (Tier::Unrecognised, "Not known"),
];

/// The rows of a list that shows every state: this device first.
pub(super) fn every_state_of_a_device() -> Vec<DeviceRow> {
    vec![
        device(1, DeviceState::Active, true),
        device(2, DeviceState::Active, false),
        device(3, DeviceState::Standby, false),
        device(4, DeviceState::Revoked, false),
        device(5, DeviceState::Removed, false),
    ]
}

/// The shell on the Devices page showing `devices`.
pub(super) fn at(devices: DevicesPage) -> Shell {
    let settings = KeepPage {
        page: Page::Devices,
        ..loaded(space(40, None))
    };
    changed(settings_page(settings), |shell| shell.devices = devices)
}

/// The page that shows `rows` while no removal waits.
pub(super) const fn shown(rows: Vec<DeviceRow>) -> DevicesPage {
    DevicesPage::Loaded {
        rows,
        removal: None,
    }
}

/// The page that shows every state of a device while a removal waits for
/// `wait`.
fn waiting(wait: RemovalWait) -> DevicesPage {
    DevicesPage::Loaded {
        rows: every_state_of_a_device(),
        removal: Some(wait),
    }
}

/// The html of the Devices page showing `rows`, on a device protected at
/// `tier`.
fn html_of(rows: Vec<DeviceRow>, tier: Option<Tier>) -> String {
    Run::with(at(shown(rows)), held(), tier).html()
}

/// The states of this page, by name.
pub(super) fn states() -> Vec<(String, Shell)> {
    let mut states = vec![
        (
            "devices loading".to_owned(),
            at(DevicesPage::Loading(Op::new(1))),
        ),
        ("devices empty".to_owned(), at(shown(Vec::new()))),
        (
            "devices listed".to_owned(),
            at(shown(every_state_of_a_device())),
        ),
        (
            "devices none is this one".to_owned(),
            at(shown(vec![device(2, DeviceState::Active, false)])),
        ),
    ];
    for &fault in DEVICES_FAULTS {
        states.push((format!("devices {fault:?}"), at(DevicesPage::Failed(fault))));
    }
    for &wait in REMOVAL_WAITS {
        states.push((format!("devices removal {wait:?}"), at(waiting(wait))));
    }
    states.extend(super::device_name::states());
    states
}

/// The rows of `html` as the page draws them, one string each.
pub(super) fn rows_of(html: &str) -> Vec<&str> {
    html.split("<li class=\"device-row\">")
        .skip(1)
        .map(|rest| rest.split("</li>").next().unwrap_or_default())
        .collect()
}

#[test]
fn the_page_has_its_intro_and_the_link_marker() {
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
}

#[test]
fn each_device_is_a_row_with_its_fingerprint_and_no_invented_date() {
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
fn the_row_of_this_device_has_no_remove_and_says_that_the_app_cannot_remove_it_yet() {
    let html = html_of(every_state_of_a_device(), Some(Tier::SystemLogin));
    let rows = rows_of(&html);
    let own = rows[0];
    assert!(!own.contains("shell-devices-remove"), "{own}");
    assert!(!own.contains(">Remove<"), "{own}");
    assert!(!own.contains("Not built yet: Removing a device"), "{own}");
    assert!(
        own.contains("This app cannot remove this device yet."),
        "{own}"
    );
    let html = Run::speaking(at(shown(every_state_of_a_device())), Language::SPANISH).html();
    let own = rows_of(&html)[0];
    assert!(
        own.contains("Esta aplicación todavía no puede quitar este dispositivo."),
        "{own}"
    );
}

#[test]
fn a_this_device_row_that_is_removed_has_no_remove_and_no_line_on_removing_it() {
    let html = html_of(vec![device(1, DeviceState::Removed, true)], None);
    assert!(html.contains(">Removed<"), "{html}");
    for text in [
        "form=\"shell-devices-remove\"",
        ">Remove<",
        "Not built yet: Removing a device",
        "This app cannot remove this device yet.",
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
        // The marker and the button that it describes, each row its own.
        let marker = format!("shell-devices-remove-marker-{number}");
        assert_eq!(row.contains(&format!("id=\"{marker}\"")), remove, "{row}");
        let off = format!("aria-disabled=\"true\" aria-describedby=\"{marker}\"");
        assert_eq!(row.contains(&off), remove, "{row}");
        assert!(
            !row.contains("This app cannot remove this device yet.") || number == 0,
            "{row}"
        );
    }
}

#[test]
fn a_page_that_is_read_says_so_and_a_list_with_nothing_says_that() {
    let loading = Run::at(at(DevicesPage::Loading(Op::new(1)))).html();
    assert!(loading.contains("Reading your devices"), "{loading}");
    assert!(rows_of(&loading).is_empty(), "{loading}");
    let empty = Run::at(at(shown(Vec::new()))).html();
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
        devices: Ok(own_devices(every_state_of_a_device())),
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
    assert_eq!(run.model().devices, shown(every_state_of_a_device()));
    assert_eq!(rows_of(&run.html()).len(), 5, "{}", run.html());
}

#[test]
fn try_again_reads_the_devices_once_more_and_the_list_replaces_the_notice() {
    let mut run = Run::at(at(DevicesPage::Failed(DevicesFault::Store)));
    run.chat.rewrite(|script| {
        script.devices = Ok(own_devices(vec![device(1, DeviceState::Active, true)]));
    });
    assert!(run.press(ShellControl::Devices(DevicesPress::Retry)));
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
    assert!(run.press(ShellControl::Devices(DevicesPress::Retry)));
    assert_eq!(
        run.model().devices,
        DevicesPage::Failed(DevicesFault::Store)
    );
}

#[test]
fn the_markers_of_the_page_do_nothing() {
    let mut run = Run::at(at(shown(every_state_of_a_device())));
    assert_does_nothing(&mut run, ShellControl::Devices(DevicesPress::Link));
    assert_does_nothing(&mut run, ShellControl::Devices(DevicesPress::Remove));
}

#[test]
fn nothing_is_asked_of_the_port_for_a_list_that_is_already_shown() {
    let mut run = Run::at(at(shown(every_state_of_a_device())));
    assert!(run.press(ShellControl::PageDevices));
    assert_eq!(run.chat.calls(), [ChatCall::NextEvent]);
}

#[test]
fn the_shell_without_the_page_open_draws_no_row() {
    let html = Run::at(open_with_two()).html();
    assert!(!html.contains("device-row"), "{html}");
}

// ---- the removal of a device that is not finished -------------------------

/// The words for each cause, in English and in Spanish.
const REMOVAL_WORDS: [(RemovalWait, &str, &str); 4] = [
    (
        RemovalWait::Refused,
        "Removing a device is not finished. Your node did not accept the new key of your inbox. Until it does, the removed device can still leave messages in this inbox. Pigeon Swarm tries again by itself while it is open.",
        "Todavía no se ha terminado de quitar un dispositivo. Tu nodo no ha aceptado la clave nueva de tu buzón. Hasta entonces, el dispositivo quitado puede seguir dejando mensajes en este buzón. Pigeon Swarm lo vuelve a intentar solo mientras esté abierto.",
    ),
    (
        RemovalWait::LocalFailure,
        "Removing a device is not finished. Pigeon Swarm could not read or save data on this device. Check that this device has free space. It tries again by itself while it is open.",
        "Todavía no se ha terminado de quitar un dispositivo. Pigeon Swarm no ha podido leer o guardar datos en este dispositivo. Comprueba que tiene espacio libre. Lo vuelve a intentar solo mientras esté abierto.",
    ),
    (
        RemovalWait::NoAnswer,
        "Removing a device is not finished. This device has not been able to change the key of your inbox at your node yet. Until it does, the removed device can still leave messages in this inbox. Pigeon Swarm tries again by itself while it is open.",
        "Todavía no se ha terminado de quitar un dispositivo. Este dispositivo aún no ha podido cambiar la clave de tu buzón en tu nodo. Hasta entonces, el dispositivo quitado puede seguir dejando mensajes en este buzón. Pigeon Swarm lo vuelve a intentar solo mientras esté abierto.",
    ),
    (
        RemovalWait::ContactsNotTold,
        "The inbox of this device is new or has changed. Some contacts have not been told yet, so their messages can take longer to arrive. Pigeon Swarm tries again by itself while it is open.",
        "El buzón de este dispositivo es nuevo o ha cambiado. Algunos contactos aún no lo saben, así que sus mensajes pueden tardar más en llegar. Pigeon Swarm lo vuelve a intentar solo mientras esté abierto.",
    ),
];

/// How the page draws `text`: a plain paragraph of the page.
fn paragraph(text: &str) -> String {
    format!("<p class=\"settings-card-text\">{text}</p>")
}

/// Asserts that `html` holds none of the texts of a removal that waits, in
/// either language.
#[track_caller]
fn assert_no_removal_waits(html: &str) {
    for (wait, english, spanish) in REMOVAL_WORDS {
        assert!(!html.contains(english), "{wait:?} in {html}");
        assert!(!html.contains(spanish), "{wait:?} in {html}");
    }
}

#[test]
fn each_cause_of_a_removal_that_waits_has_its_signed_words_in_both_languages() {
    let covered: Vec<RemovalWait> = REMOVAL_WORDS.iter().map(|(wait, ..)| *wait).collect();
    for wait in REMOVAL_WAITS {
        assert!(covered.contains(wait), "{wait:?}");
    }
    for (wait, english, spanish) in REMOVAL_WORDS {
        for (language, text) in [(Language::ENGLISH, english), (Language::SPANISH, spanish)] {
            let html = Run::speaking(at(waiting(wait)), language).html();
            assert!(html.contains(&paragraph(text)), "{wait:?} {html}");
        }
    }
}

#[test]
fn the_text_of_a_removal_that_waits_is_all_that_it_adds_and_stands_above_the_list() {
    let quiet = Run::at(at(shown(every_state_of_a_device()))).html();
    assert_no_removal_waits(&quiet);
    for (wait, english, _) in REMOVAL_WORDS {
        let html = Run::at(at(waiting(wait))).html();
        let text = paragraph(english);
        // One text, and nothing beside it: no box, no mark, no button, no time
        // and no count.
        assert_eq!(html.replacen(&text, "", 1), quiet, "{wait:?}");
        let place = html.find(&text);
        assert!(html.find("These devices can use your account.") < place);
        assert!(place < html.find("device-list"), "{html}");
    }
}

#[test]
fn the_text_of_a_removal_that_waits_stands_over_an_empty_list_too() {
    let page = DevicesPage::Loaded {
        rows: Vec::new(),
        removal: Some(RemovalWait::LocalFailure),
    };
    let html = Run::at(at(page)).html();
    let place = html.find(&paragraph(REMOVAL_WORDS[1].1));
    assert!(place.is_some(), "{html}");
    assert!(place < html.find("No devices are listed"), "{html}");
}

#[test]
fn the_text_is_there_when_the_page_opens_follows_the_runtime_and_goes_when_nothing_waits() {
    let script = ChatScript {
        devices: Ok(OwnDevices {
            rows: every_state_of_a_device(),
            waits: vec![RemovalWait::ContactsNotTold, RemovalWait::NoAnswer],
        }),
        ..held()
    };
    let mut run = Run::with(
        settings_page(loaded(space(40, None))),
        script,
        Some(Tier::SystemLogin),
    );
    assert!(run.press(ShellControl::PageDevices));
    let [_, _, (_, no_answer, _), (_, messages, _)] = REMOVAL_WORDS;
    assert!(run.html().contains(no_answer), "{}", run.html());
    assert!(!run.html().contains(messages), "{}", run.html());
    let round = |waits| ShellEvent::Runtime(ChatEvent::RemovalWaits(waits));
    run.apply(round(vec![RemovalWait::ContactsNotTold]));
    assert!(!run.html().contains(no_answer), "{}", run.html());
    assert!(run.html().contains(messages), "{}", run.html());
    run.apply(round(vec![]));
    assert_no_removal_waits(&run.html());
    assert_eq!(rows_of(&run.html()).len(), 5, "{}", run.html());
    // The page read the devices once: the runtime told it the rest.
    assert_eq!(
        run.chat.calls(),
        [ChatCall::NextEvent, ChatCall::OwnDevices]
    );
}

#[test]
fn no_other_page_says_that_a_removal_waits() {
    for page in [
        Page::Account,
        Page::Security,
        Page::Privacy,
        Page::Language,
        Page::Accessibility,
        Page::Nodes,
    ] {
        let mut shell = at(waiting(RemovalWait::Refused));
        if let Some(settings) = &mut shell.settings {
            settings.page = page;
        }
        assert_no_removal_waits(&Run::at(shell).html());
    }
    let mut closed = at(waiting(RemovalWait::Refused));
    closed.settings = None;
    assert_no_removal_waits(&Run::at(closed).html());
}

#[test]
fn no_text_of_the_page_gives_a_time_or_says_what_a_removed_device_cannot_read() {
    let forbidden = [
        (
            Language::ENGLISH,
            [
                "48",
                "hour",
                "at once",
                "safe",
                "cannot read",
                "can no longer",
                "will no longer",
            ],
        ),
        (
            Language::SPANISH,
            [
                "48",
                " hora",
                "al instante",
                "segur",
                "no puede leer",
                "ya no puede",
                "ya no podrá leer",
            ],
        ),
    ];
    for (language, words) in forbidden {
        for (name, shell) in states() {
            let html = Run::speaking(shell, language).html().to_lowercase();
            let start = html.find("settings-card-text").expect("the page is drawn");
            for word in words {
                assert!(!html[start..].contains(word), "{word} on {name}: {html}");
            }
        }
    }
}
