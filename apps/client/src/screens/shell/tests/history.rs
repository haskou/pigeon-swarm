// SPDX-License-Identifier: AGPL-3.0-only
//! Freeing space in a page: the notice of a full history, deleting the
//! history of a chat, and the message history card of the settings page.

use super::conversation::{ada, chatting, read, talking};
use super::variants::{CLEAR_FAULTS, FULLS, KEEP_FAULTS};
use super::{Run, changed, held, open_with_two, say};
use crate::model::shell::strings::history as strings;
use crate::model::shell::{
    Choice, Composer, ComposerPhase, Erase, Form, Full, KeepPage, LanguageNote, Main, Op, Page,
    Read, Save, Shell, StoredChoice, Subject,
};
use crate::port::chat::{MessageText, Trust};
use crate::port::doubles::chat::{ChatCall, ChatScript, contact, key};
use crate::port::senders::SenderPlace;
use crate::port::space::{ClearFault, Fullness, KEEP_MAX, KEEP_MIN, KeepNewest, Space, SpaceFault};
use crate::screens::shell::handlers::{
    FieldForm, KEEP_ALL, KEEP_CHOICE, KEEP_NEWEST, ShellControl, erase_chat_form,
};
use crate::screens::shell::settings::form_key;
use crate::test_probes::{escaped, marked_parts};
use crate::text::Language;
use crate::text::history::{erase, full, keep, settings as page};

/// `rows` as a retention.
fn newest(rows: u32) -> KeepNewest {
    KeepNewest::new(rows).expect("in range")
}

/// The space at `percent` of its bound, with the retention `keep`.
pub(super) fn space(percent: u64, keep: Option<KeepNewest>) -> Space {
    Space {
        fullness: Fullness::of(percent, 100),
        keep,
    }
}

/// The chat with Ada and Bruno listed, in which the composer of Ada is at
/// `phase` holding `refill`.
fn full_chat(phase: ComposerPhase, refill: Option<&str>) -> Shell {
    let mut shell = talking();
    shell.contacts.rows = vec![contact(1, "Ada"), contact(2, "Bruno")];
    shell.composers.insert(
        key(1),
        Composer {
            phase,
            form: 2,
            refill: refill.map(|text| MessageText::new(text.to_owned())),
            unsent: None,
        },
    );
    shell
}

/// The settings page at `settings` over the open account.
pub(super) fn settings_page(settings: KeepPage) -> Shell {
    changed(open_with_two(), |shell| shell.settings = Some(settings))
}

/// A page whose space was read.
pub(super) fn loaded(space: Space) -> KeepPage {
    KeepPage {
        read: Read::Loaded(space),
        form: None,
        save: Save::Idle,
        page: Page::Privacy,
        language: LanguageNote::None,
    }
}

/// Every notice, every state of the deletion and every page of the settings, by
/// name, in parts of about the same number of controls: the notices, the
/// deletion, privacy, language and who may write; the nodes; the account, the
/// devices and the security; the password; the profiles; the username.
pub(super) fn parts() -> [Vec<(String, Shell)>; 6] {
    let mut privacy = notice_states();
    privacy.extend(super::unsaved::states());
    privacy.extend(settings_states());
    privacy.extend(super::strangers::states());
    let mut account = super::account::states();
    account.extend(super::devices::states());
    account.extend(super::security::states());
    [
        privacy,
        super::nodes::states(),
        account,
        super::password::states(),
        super::profile::states(),
        super::username::states(),
    ]
}

/// The states of a full history and of its deletion, by name.
fn notice_states() -> Vec<(String, Shell)> {
    let mut states = Vec::new();
    for &kind in FULLS {
        states.push((
            format!("full {kind:?}"),
            full_chat(ComposerPhase::Full(kind), Some("hola")),
        ));
    }
    let asking = |fault| Erase::Asking {
        with: Subject::of(&contact(1, "Ada")),
        fault,
    };
    let mut erases = vec![
        ("choosing".to_owned(), Erase::Choosing),
        ("asking".to_owned(), asking(None)),
        (
            "deleting".to_owned(),
            Erase::Deleting {
                with: Subject::of(&contact(1, "Ada")),
                op: Op::new(0),
            },
        ),
    ];
    for &fault in CLEAR_FAULTS {
        erases.push((format!("erase {fault:?}"), asking(Some(fault))));
    }
    for (name, erase) in erases {
        let mut shell = full_chat(ComposerPhase::Full(Full::Device), Some("hola"));
        shell.erase = Some(erase);
        states.push((name, shell));
    }
    let mut emptied = chatting(ada(Trust::NotVerified), read(Vec::new()));
    emptied.deleted = Some(key(1));
    states.push(("emptied".to_owned(), emptied));
    let mut gone = super::alias::on_ada();
    if let Main::Contact(details) = gone.main_mut() {
        details.erased = true;
    }
    states.push(("details, history deleted".to_owned(), gone));
    states
}

/// The states of the settings page about privacy and language, by name.
fn settings_states() -> Vec<(String, Shell)> {
    let mut states = Vec::new();
    let page = settings_page;
    let form = |choice, typed: &str, invalid| {
        Some(Form {
            choice,
            typed: typed.to_owned(),
            invalid,
        })
    };
    states.extend(vec![
        (
            "settings loading".to_owned(),
            page(KeepPage {
                read: Read::Loading(Op::new(0)),
                form: None,
                save: Save::Idle,
                page: Page::Privacy,
                language: LanguageNote::None,
            }),
        ),
        (
            "settings unread".to_owned(),
            page(KeepPage {
                read: Read::Failed(SpaceFault::Store),
                form: None,
                save: Save::Idle,
                page: Page::Privacy,
                language: LanguageNote::None,
            }),
        ),
        ("settings none".to_owned(), page(loaded(space(40, None)))),
        (
            "settings newest".to_owned(),
            page(loaded(space(97, Some(newest(500))))),
        ),
        (
            "settings out of range".to_owned(),
            page(KeepPage {
                form: form(Choice::Newest, "99", true),
                ..loaded(space(40, None))
            }),
        ),
        (
            "settings confirming".to_owned(),
            page(KeepPage {
                form: form(Choice::Newest, "300", false),
                save: Save::Confirming(newest(300)),
                ..loaded(space(97, None))
            }),
        ),
        (
            "settings saving".to_owned(),
            page(KeepPage {
                save: Save::Saving {
                    op: Op::new(1),
                    keep: None,
                },
                ..loaded(space(40, None))
            }),
        ),
        (
            "settings saved newest".to_owned(),
            page(KeepPage {
                form: form(Choice::Newest, "300", false),
                save: Save::Saved(Some(newest(300))),
                ..loaded(space(12, Some(newest(300))))
            }),
        ),
        (
            "settings saved all".to_owned(),
            page(KeepPage {
                save: Save::Saved(None),
                ..loaded(space(40, None))
            }),
        ),
    ]);
    states.extend(language_states());
    states.extend(accessibility_states());
    for &fault in KEEP_FAULTS {
        states.push((
            format!("settings {fault:?}"),
            page(KeepPage {
                save: Save::Failed(fault),
                ..loaded(space(40, None))
            }),
        ));
    }
    states
}

/// The states of the accessibility page, by name: each choice, with and without
/// a write that failed.
fn accessibility_states() -> Vec<(String, Shell)> {
    SenderPlace::ALL
        .into_iter()
        .flat_map(|value| [false, true].map(|not_saved| StoredChoice { value, not_saved }))
        .map(|senders| {
            let settings = KeepPage {
                page: Page::Accessibility,
                ..loaded(space(40, None))
            };
            let shell = changed(settings_page(settings), |shell| shell.senders = senders);
            (format!("settings accessibility {senders:?}"), shell)
        })
        .collect()
}

/// The states of the language page, by name.
fn language_states() -> Vec<(String, Shell)> {
    [
        ("language", LanguageNote::None),
        (
            "language saved English",
            LanguageNote::Saved(Language::ENGLISH),
        ),
        (
            "language saved Spanish",
            LanguageNote::Saved(Language::SPANISH),
        ),
        ("language not changed", LanguageNote::NotChanged),
    ]
    .into_iter()
    .map(|(name, note)| {
        let settings = KeepPage {
            page: Page::Language,
            language: note,
            ..loaded(space(40, None))
        };
        (format!("settings {name}"), settings_page(settings))
    })
    .collect()
}

// ---- the notice of a full history -----------------------------------------

#[test]
fn a_full_chat_says_nothing_was_sent_and_offers_both_ways_out() {
    let run = Run::at(full_chat(
        ComposerPhase::Full(Full::Chat),
        Some("Are you free?"),
    ));
    let html = run.html();
    assert!(html.contains(&say(full::SEND_CHAT_TITLE)), "{html}");
    assert!(
        html.contains(&crate::test_probes::escaped(&say(full::SEND_CHAT_TEXT))),
        "{html}"
    );
    assert!(html.contains(&say(full::ACTION_DELETE_THIS)), "{html}");
    assert!(html.contains(&say(full::ACTION_KEEP)), "{html}");
    assert!(!html.contains(&say(full::ACTION_DELETE_ANY)), "{html}");
}

#[test]
fn a_full_device_offers_the_list_of_chats_and_the_retention() {
    let html = Run::at(full_chat(ComposerPhase::Full(Full::Device), None)).html();
    assert!(html.contains(&say(full::SEND_DEVICE_TITLE)), "{html}");
    assert!(html.contains(&say(full::ACTION_DELETE_ANY)), "{html}");
    assert!(html.contains(&say(full::ACTION_KEEP)), "{html}");
    assert!(!html.contains(&say(full::ACTION_DELETE_THIS)), "{html}");
}

#[test]
fn the_refused_text_is_still_in_the_box() {
    let html = Run::at(full_chat(
        ComposerPhase::Full(Full::Chat),
        Some("Are you free?"),
    ))
    .html();
    assert!(html.contains("value=\"Are you free?\""), "{html}");
}

#[test]
fn a_refused_text_in_the_box_is_text_never_markup() {
    let planted = "\"><script>planted()</script>";
    let html = Run::at(full_chat(ComposerPhase::Full(Full::Chat), Some(planted))).html();
    assert!(!html.contains("<script>planted"), "{html}");
}

#[test]
fn the_notice_of_a_full_chat_deletes_nothing_by_itself() {
    let mut run = Run::at(full_chat(ComposerPhase::Full(Full::Chat), Some("x")));
    assert!(run.press(ShellControl::EraseThis));
    assert_eq!(
        run.model().erase,
        Some(Erase::Asking {
            with: Subject::of(&contact(1, "Ada")),
            fault: None
        })
    );
    assert!(
        !run.chat
            .calls()
            .iter()
            .any(|call| matches!(call, ChatCall::DeleteHistory(_)))
    );
}

#[test]
fn the_notice_of_a_full_device_opens_the_list_of_chats() {
    let mut run = Run::at(full_chat(ComposerPhase::Full(Full::Device), Some("x")));
    assert!(run.press(ShellControl::ErasePick));
    let html = run.html();
    assert!(html.contains(&say(erase::PICK_TITLE)), "{html}");
    assert!(html.contains("<bdi>Ada</bdi>"), "{html}");
    assert!(html.contains("<bdi>Bruno</bdi>"), "{html}");
    assert!(run.page.shows_id(&erase_chat_form(0)), "{html}");
    assert!(run.page.shows_id(&erase_chat_form(1)), "{html}");
}

#[test]
fn choose_how_many_to_keep_opens_the_settings_page_and_keeps_the_text() {
    let mut run = Run::at(full_chat(ComposerPhase::Full(Full::Chat), Some("hola")));
    assert!(run.press(ShellControl::KeepFewer));
    let html = run.html();
    assert!(html.contains(&say(keep::CARD)), "{html}");
    assert!(run.chat.calls().contains(&ChatCall::HistorySpace));
    assert_eq!(
        run.model()
            .composer(key(1))
            .refill
            .map(|text| text.as_text().to_owned()),
        Some("hola".to_owned())
    );
    assert!(run.press(ShellControl::SettingsBack));
    assert!(run.html().contains("value=\"hola\""));
}

// ---- deleting the history of a chat ---------------------------------------

#[test]
fn the_details_have_a_row_that_deletes_the_history_of_that_chat_only_on_this_device() {
    let mut run = Run::at(talking());
    assert!(run.press(ShellControl::ChatDetails));
    let html = run.html();
    assert!(html.contains(&say(erase::MENU_TITLE)), "{html}");
    assert!(html.contains(&say(erase::MENU_SUB)), "{html}");
    assert!(run.press(ShellControl::EraseThis));
    let html = run.html();
    assert!(html.contains(&say(erase::TITLE)), "{html}");
    assert!(html.contains(&say(erase::BODY)), "{html}");
    assert!(html.contains(&say(erase::NOTE)), "{html}");
    assert!(html.contains("<bdi>Ada</bdi>"), "{html}");
    assert!(html.contains(&say(erase::CONFIRM)), "{html}");
    assert!(html.contains(&say(erase::CANCEL)), "{html}");
}

#[test]
fn nothing_is_deleted_until_the_confirmation_and_cancel_deletes_nothing() {
    let mut run = Run::at(talking());
    assert!(run.press(ShellControl::ChatDetails));
    assert!(run.press(ShellControl::EraseThis));
    assert!(run.press(ShellControl::EraseCancel));
    assert_eq!(run.model().erase, None);
    assert!(
        !run.chat
            .calls()
            .iter()
            .any(|call| matches!(call, ChatCall::DeleteHistory(_)))
    );
    assert!(!run.html().contains(&say(erase::TITLE)));
}

#[test]
fn the_confirmation_deletes_that_chat_and_shows_it_empty_with_the_text_kept() {
    let mut run = Run::at(full_chat(ComposerPhase::Full(Full::Chat), Some("hola")));
    assert!(run.press(ShellControl::EraseThis));
    assert!(run.press(ShellControl::EraseConfirm));
    assert!(run.chat.calls().contains(&ChatCall::DeleteHistory(key(1))));
    let model = run.model();
    assert_eq!(model.erase, None);
    assert_eq!(model.deleted, Some(key(1)));
    assert_eq!(model.composer(key(1)).phase, ComposerPhase::Ready);
    let html = run.html();
    assert!(html.contains(&say(erase::DELETED)), "{html}");
    assert!(html.contains(&say(erase::EMPTY)), "{html}");
    assert!(html.contains("value=\"hola\""), "{html}");
    assert!(!html.contains(&say(full::SEND_CHAT_TITLE)), "{html}");
}

#[test]
fn a_chat_of_the_list_is_deleted_after_its_own_confirmation() {
    let mut run = Run::at(full_chat(ComposerPhase::Full(Full::Device), Some("hola")));
    assert!(run.press(ShellControl::ErasePick));
    assert!(run.page.submit(&erase_chat_form(1), &[]));
    let html = run.html();
    assert!(html.contains(&say(erase::TITLE)), "{html}");
    assert!(html.contains("<bdi>Bruno</bdi>"), "{html}");
    assert!(run.press(ShellControl::EraseConfirm));
    assert!(run.chat.calls().contains(&ChatCall::DeleteHistory(key(2))));
}

#[test]
fn a_failed_deletion_stays_on_the_confirmation_with_both_buttons() {
    for &fault in CLEAR_FAULTS {
        let script = ChatScript {
            delete: Err(fault),
            ..held()
        };
        let mut run = Run::with(
            full_chat(ComposerPhase::Full(Full::Chat), Some("x")),
            script,
            Some(crate::port::first_run::Tier::SystemLogin),
        );
        assert!(run.press(ShellControl::EraseThis));
        assert!(run.press(ShellControl::EraseConfirm));
        let html = run.html();
        let notice = strings::clear_fault(fault);
        assert!(
            html.contains(&escaped(&say(notice.text))),
            "{fault:?}: {html}"
        );
        assert!(html.contains(&say(erase::CONFIRM)), "{fault:?}: {html}");
        assert!(html.contains(&say(erase::CANCEL)), "{fault:?}: {html}");
        assert_eq!(run.model().deleted, None);
    }
}

#[test]
fn an_unreadable_history_has_its_own_words() {
    assert_ne!(
        strings::clear_fault(ClearFault::Damaged).text,
        strings::clear_fault(ClearFault::Store).text
    );
}

#[test]
fn the_deleted_chat_says_so_until_the_next_message() {
    let mut shell = chatting(ada(Trust::NotVerified), read(Vec::new()));
    shell.deleted = Some(key(1));
    let html = Run::at(shell).html();
    assert!(html.contains(&say(erase::EMPTY)), "{html}");
    assert!(html.contains(&say(erase::DELETED)), "{html}");
}

// ---- the settings page -----------------------------------------------------

#[test]
fn the_user_settings_row_opens_the_page_and_reads_the_space() {
    let mut run = Run::at(open_with_two());
    assert!(run.press(ShellControl::UserSettings));
    let html = run.html();
    assert!(run.chat.calls().contains(&ChatCall::HistorySpace));
    for key in [page::MENU_PRIVACY, keep::CARD, keep::INTRO, page::BACK] {
        assert!(html.contains(&escaped(&say(key))), "{html}");
    }
    assert!(run.press(ShellControl::SettingsBack));
    assert!(!run.html().contains(&say(keep::CARD)));
}

#[test]
fn the_page_of_the_menu_that_is_not_built_has_the_one_marker() {
    let html = Run::at(settings_page(loaded(space(40, None)))).html();
    assert_eq!(marked_parts(&html).len(), 1, "{html}");
    for key in [
        page::MENU_ACCOUNT,
        page::MENU_DEVICES,
        page::MENU_SECURITY,
        page::MENU_NETWORKS,
        page::MENU_NODE,
    ] {
        assert!(html.contains(&say(key)), "{html}");
    }
}

#[test]
fn my_networks_says_beside_it_that_it_is_not_built() {
    for (language, entry, marker) in [
        (Language::ENGLISH, "My networks", "Not built yet"),
        (Language::SPANISH, "Mis redes", "Aún no está hecho"),
    ] {
        let html = Run::speaking(settings_page(loaded(space(40, None))), language).html();
        let start = html
            .find("<div class=\"settings-unbuilt\">")
            .expect("the entry with its marker");
        let end = html[start..].find("</div>").expect("it ends");
        let line = &html[start..start + end];
        let (button, after) = line.split_once("</button>").expect("a button");
        assert!(button.ends_with(&format!(">{entry}")), "{line}");
        assert!(after.contains(marker), "{line}");
        // It takes the focus, says that it cannot be pressed, and the marker is
        // its description.
        assert!(button.contains("type=\"button\""), "{line}");
        assert!(button.contains("aria-disabled=\"true\""), "{line}");
        assert!(!button.contains(" form="), "{line}");
        let marked = "aria-describedby=\"shell-settings-pages-marker\"";
        assert!(button.contains(marked), "{line}");
        assert!(
            after.contains(" id=\"shell-settings-pages-marker\""),
            "{line}"
        );
    }
}

#[test]
fn the_space_is_a_meter_in_percent_that_turns_orange_when_nearly_full() {
    let html = Run::at(settings_page(loaded(space(97, None)))).html();
    assert!(html.contains("97% used"), "{html}");
    assert!(html.contains("value=\"97\""), "{html}");
    assert!(html.contains("class=\"meter warn\""), "{html}");
    let html = Run::at(settings_page(loaded(space(40, None)))).html();
    assert!(html.contains("40% used"), "{html}");
    assert!(!html.contains("meter warn"), "{html}");
}

#[test]
fn the_form_has_the_two_choices_and_no_preset_numbers() {
    let html = Run::at(settings_page(loaded(space(40, None)))).html();
    assert!(html.contains(&say(keep::ALL_TITLE)), "{html}");
    assert!(html.contains(&say(keep::NEWEST_TITLE)), "{html}");
    assert!(html.contains(&say(keep::FIELD)), "{html}");
    assert!(html.contains(&say(keep::SAVE)), "{html}");
    assert!(
        html.contains(&format!("{KEEP_MIN}")) && html.contains("100,000"),
        "{html}"
    );
    assert_eq!(html.matches("type=\"radio\"").count(), 2, "{html}");
    assert_eq!(KEEP_MAX, 100_000);
}

#[test]
fn a_page_that_holds_a_retention_starts_with_it_chosen() {
    let html = Run::at(settings_page(loaded(space(40, Some(newest(500)))))).html();
    assert!(html.contains("value=\"500\""), "{html}");
    let at = html
        .find(&format!("value=\"{KEEP_NEWEST}\""))
        .expect("radio");
    let tag_end = html[at..].find('>').expect("end of tag") + at;
    assert!(html[at..tag_end].contains("checked"), "{html}");
}

#[test]
fn a_space_that_was_not_read_says_so_and_a_read_in_progress_says_so() {
    let html = Run::at(settings_page(KeepPage {
        read: Read::Failed(SpaceFault::Store),
        form: None,
        save: Save::Idle,
        page: Page::Privacy,
        language: LanguageNote::None,
    }))
    .html();
    assert!(html.contains(&say(keep::SPACE_FAILED)), "{html}");
    let html = Run::at(settings_page(KeepPage {
        read: Read::Loading(Op::new(0)),
        form: None,
        save: Save::Idle,
        page: Page::Privacy,
        language: LanguageNote::None,
    }))
    .html();
    assert!(html.contains(&say(keep::SPACE_LOADING)), "{html}");
}

/// The page of [`loaded`], whose space is at `read` instead.
fn reading(read: Read, form: Option<Form>) -> KeepPage {
    KeepPage {
        read,
        form,
        ..loaded(space(40, None))
    }
}

/// Whether the page `settings` draws the form of the retention.
fn draws_the_form(settings: KeepPage) -> bool {
    Run::at(settings_page(settings))
        .html()
        .contains("class=\"keep-form\"")
}

#[test]
fn the_form_waits_for_the_stored_setting() {
    for read in [Read::NotAsked, Read::Loading(Op::new(0))] {
        assert!(!draws_the_form(reading(read, None)), "{read:?}");
    }
    assert!(draws_the_form(loaded(space(40, Some(newest(500))))));
}

#[test]
fn a_failed_read_draws_no_form() {
    assert!(!draws_the_form(reading(
        Read::Failed(SpaceFault::Store),
        None
    )));
}

#[test]
fn the_key_of_the_form_does_not_change_when_the_space_is_read_again() {
    for (choice, typed, keep) in [
        (Choice::All, "1000", None),
        (Choice::Newest, "500", Some(newest(500))),
    ] {
        let sent = Some(Form {
            choice,
            typed: typed.to_owned(),
            invalid: false,
        });
        let again = reading(Read::Loading(Op::new(3)), sent.clone());
        assert!(draws_the_form(again.clone()), "{choice:?}");
        for read in [
            Read::Loaded(space(20, keep)),
            Read::Failed(SpaceFault::Store),
        ] {
            let ended = reading(read, sent.clone());
            assert_eq!(form_key(&again), form_key(&ended), "{read:?}");
        }
    }
}

/// Sends the retention form of a page with `keep`: the choice and the number.
fn send_keep(run: &mut Run, choice: &str, count: &str) {
    let form = FieldForm::Keep;
    assert!(
        run.page
            .submit(form.form(), &[(KEEP_CHOICE, choice), (form.field(), count)])
    );
}

#[test]
fn a_number_out_of_range_is_refused_on_the_page_and_nothing_is_saved() {
    let mut run = Run::at(settings_page(loaded(space(40, None))));
    send_keep(&mut run, KEEP_NEWEST, "99");
    let html = run.html();
    assert!(
        html.contains("Enter a whole number from 100 to 100,000."),
        "{html}"
    );
    assert!(html.contains("field error"), "{html}");
    assert!(
        !run.chat
            .calls()
            .iter()
            .any(|call| matches!(call, ChatCall::SetKeep(_)))
    );
}

#[test]
fn a_retention_that_deletes_asks_first_and_names_the_number() {
    let mut run = Run::at(settings_page(loaded(space(97, None))));
    send_keep(&mut run, KEEP_NEWEST, "1,000");
    let html = run.html();
    assert!(
        html.contains("Keep only the newest 1,000 messages of each chat?"),
        "{html}"
    );
    assert!(html.contains(&say(keep::CONFIRM_BODY)), "{html}");
    assert!(html.contains(&escaped(&say(keep::CONFIRM_NOTE))), "{html}");
    assert!(
        !run.chat
            .calls()
            .iter()
            .any(|call| matches!(call, ChatCall::SetKeep(_)))
    );
    assert!(run.press(ShellControl::KeepCancel));
    assert!(!run.html().contains("Keep only the newest 1,000"));
}

#[test]
fn the_confirmation_saves_the_retention_and_says_so() {
    let mut run = Run::at(settings_page(loaded(space(97, None))));
    send_keep(&mut run, KEEP_NEWEST, "1000");
    assert!(run.press(ShellControl::KeepConfirm));
    assert!(
        run.chat
            .calls()
            .contains(&ChatCall::SetKeep(Some(newest(1000))))
    );
    let html = run.html();
    assert!(
        html.contains("Saved. Each chat now keeps its newest 1,000 messages."),
        "{html}"
    );
    // The space is read again after a save.
    assert_eq!(
        run.chat
            .calls()
            .iter()
            .filter(|call| **call == ChatCall::HistorySpace)
            .count(),
        1
    );
}

#[test]
fn keeping_every_message_saves_with_no_question() {
    let mut run = Run::at(settings_page(loaded(space(40, Some(newest(500))))));
    send_keep(&mut run, KEEP_ALL, "500");
    assert!(run.chat.calls().contains(&ChatCall::SetKeep(None)));
    assert!(run.html().contains(&say(keep::ALL_SAVED)));
}

#[test]
fn a_save_that_failed_says_so_and_can_be_tried_again() {
    for &fault in KEEP_FAULTS {
        let script = ChatScript {
            keep: Err(fault),
            ..held()
        };
        let mut run = Run::with(
            settings_page(loaded(space(40, None))),
            script,
            Some(crate::port::first_run::Tier::SystemLogin),
        );
        send_keep(&mut run, KEEP_ALL, "1000");
        let notice = strings::keep_fault(fault);
        let html = run.html();
        assert!(
            html.contains(&escaped(&say(notice.text))),
            "{fault:?}: {html}"
        );
        assert!(run.page.shows_id(FieldForm::Keep.form()), "{html}");
    }
}

#[test]
fn the_free_note_and_the_help_stay_under_the_field() {
    let html = Run::at(settings_page(loaded(space(40, None)))).html();
    assert!(html.contains(&escaped(&say(keep::FREE_NOTE))), "{html}");
    assert!(
        html.contains("From 100 to 100,000. A chat with fewer messages is not changed."),
        "{html}"
    );
}

#[test]
fn the_deletion_of_a_history_scrolls_inside_in_each_of_its_states() {
    let asking = |fault| Erase::Asking {
        with: Subject::of(&contact(1, "Ada")),
        fault,
    };
    for erase in [
        Erase::Choosing,
        asking(None),
        asking(Some(ClearFault::Damaged)),
    ] {
        let refused = matches!(erase, Erase::Asking { fault: Some(_), .. });
        let shell = changed(open_with_two(), |shell| shell.erase = Some(erase));
        let html = Run::at(shell).html();
        assert!(html.contains("class=\"dialog scrolls\""), "{html}");
        // The reason comes into sight.
        let shown = html.contains("<div class=\"asked-again\"><div class=\"note");
        assert_eq!(shown, refused, "{html}");
    }
}
