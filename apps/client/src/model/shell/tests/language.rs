// SPDX-License-Identifier: AGPL-3.0-only
//! The pages of the settings and the line after a choice of language.

use super::conversation::listed;
use super::{moved, refused};
use crate::model::shell::{LanguageNote, Page, Refusal, Shell, ShellEffect, ShellEvent, UserEvent};
use crate::text::Language;

/// The press of `event`.
fn user(event: UserEvent) -> ShellEvent {
    ShellEvent::User(event)
}

/// The settings page, open on the privacy page.
fn settings() -> Shell {
    let mut shell = listed();
    moved(&mut shell, user(UserEvent::SettingsPressed));
    shell
}

/// The page and the note the settings show.
fn shown(shell: &Shell) -> (Page, LanguageNote) {
    let settings = shell.settings.as_ref().expect("the settings are open");
    (settings.page, settings.language)
}

#[test]
fn the_settings_open_on_the_privacy_page_with_no_note() {
    assert_eq!(shown(&settings()), (Page::Privacy, LanguageNote::None));
}

#[test]
fn the_menu_opens_the_language_page_and_the_privacy_page_again() {
    let mut shell = settings();
    let effect = moved(
        &mut shell,
        user(UserEvent::SettingsPagePressed(Page::Language)),
    );
    assert_eq!(effect, ShellEffect::None);
    assert_eq!(shown(&shell).0, Page::Language);
    moved(
        &mut shell,
        user(UserEvent::SettingsPagePressed(Page::Privacy)),
    );
    assert_eq!(shown(&shell).0, Page::Privacy);
}

#[test]
fn a_menu_item_with_no_settings_open_is_refused() {
    let mut shell = listed();
    let refusal = refused(
        &mut shell,
        user(UserEvent::SettingsPagePressed(Page::Language)),
    );
    assert_eq!(refusal, Refusal::Unexpected);
}

#[test]
fn a_kept_choice_is_a_saved_note_and_a_failed_one_is_not_changed() {
    let mut shell = settings();
    moved(
        &mut shell,
        user(UserEvent::SettingsPagePressed(Page::Language)),
    );
    moved(
        &mut shell,
        user(UserEvent::LanguageKept {
            language: Language::SPANISH,
            kept: true,
        }),
    );
    assert_eq!(
        shown(&shell),
        (Page::Language, LanguageNote::Saved(Language::SPANISH))
    );
    moved(
        &mut shell,
        user(UserEvent::LanguageKept {
            language: Language::ENGLISH,
            kept: false,
        }),
    );
    assert_eq!(shown(&shell), (Page::Language, LanguageNote::NotChanged));
}

#[test]
fn a_choice_answered_off_the_language_page_is_refused() {
    let mut shell = settings();
    let refusal = refused(
        &mut shell,
        user(UserEvent::LanguageKept {
            language: Language::SPANISH,
            kept: true,
        }),
    );
    assert_eq!(refusal, Refusal::Unexpected);
}

#[test]
fn a_choice_with_no_settings_open_is_refused() {
    let mut shell = listed();
    let refusal = refused(
        &mut shell,
        user(UserEvent::LanguageKept {
            language: Language::SPANISH,
            kept: true,
        }),
    );
    assert_eq!(refusal, Refusal::Unexpected);
}

#[test]
fn the_note_is_gone_when_the_language_page_is_opened_again() {
    let mut shell = settings();
    moved(
        &mut shell,
        user(UserEvent::SettingsPagePressed(Page::Language)),
    );
    moved(
        &mut shell,
        user(UserEvent::LanguageKept {
            language: Language::SPANISH,
            kept: true,
        }),
    );
    moved(
        &mut shell,
        user(UserEvent::SettingsPagePressed(Page::Privacy)),
    );
    moved(
        &mut shell,
        user(UserEvent::SettingsPagePressed(Page::Language)),
    );
    assert_eq!(shown(&shell), (Page::Language, LanguageNote::None));
}
