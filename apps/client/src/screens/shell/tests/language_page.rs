// SPDX-License-Identifier: AGPL-3.0-only
//! The language page of the settings: the two choices, the one-press change of
//! the whole app, and a choice that could not be kept.

use std::cell::Cell;
use std::path::{Path, PathBuf};
use std::rc::Rc;

use dioxus::prelude::*;
use pigeon_platform::data_dir::private_tempdir;
use pigeon_platform::utc_offset::UtcOffset;

use super::history::{loaded, settings_page, space};
use super::{Run, changed, held, open_with_two};
use crate::backend::settings;
use crate::model::settings::Language as Chosen;
use crate::model::shell::{KeepPage, LanguageNote, Page, Shell};
use crate::port::chat::ChatBackend;
use crate::port::doubles::chat::{ChatCall, ChatDouble};
use crate::port::first_run::Tier;
use crate::port::language::{LanguageStore, NotKept};
use crate::screens::shell::handlers::ShellControl;
use crate::screens::shell::{ChatHandle, LanguageHandle, OffsetHandle, ShellView};
use crate::startup::start_language;
use crate::test_probes::Page as TestPage;
use crate::text::Language;

/// A place that keeps the choice, or fails to, and counts the writes.
struct Store {
    works: bool,
    writes: Cell<usize>,
}

impl LanguageStore for Store {
    fn keep(&self, _language: Language) -> Result<(), NotKept> {
        self.writes.set(self.writes.get() + 1);
        if self.works { Ok(()) } else { Err(NotKept) }
    }
}

/// The settings page at the language page, over the open account, with the
/// last choice `note`.
fn language_page(note: LanguageNote) -> Shell {
    settings_page(KeepPage {
        page: Page::Language,
        language: note,
        ..loaded(space(40, None))
    })
}

/// The shell at `start` in a page that keeps the choice in `store`.
fn run_with(start: Shell, store: &Rc<Store>) -> Run {
    let store: Rc<dyn LanguageStore> = store.clone();
    run_over(start, &store)
}

/// As [`run_with`], over any place that keeps the choice.
fn run_over(start: Shell, store: &Rc<dyn LanguageStore>) -> Run {
    let chat = Rc::new(ChatDouble::new(held()));
    let seen = Rc::new(std::cell::RefCell::new(start.clone()));
    let mut page = TestPage::open({
        let (chat, seen, store) = (Rc::clone(&chat), Rc::clone(&seen), Rc::clone(store));
        move || {
            let port: Rc<dyn ChatBackend> = chat.clone();
            use_context_provider(|| ChatHandle(port));
            use_context_provider(|| OffsetHandle::fixed(UtcOffset::UTC));
            use_context_provider(|| LanguageHandle(Rc::clone(&store)));
            let shell = use_signal(|| start.clone());
            seen.replace(shell.read().clone());
            rsx! {
                ShellView { shell, tier: Some(Tier::SystemLogin) }
            }
        }
    });
    page.redraw();
    Run {
        page,
        chat,
        seen,
        shell: Rc::default(),
        locked: Rc::default(),
    }
}

fn store(works: bool) -> Rc<Store> {
    Rc::new(Store {
        works,
        writes: Cell::new(0),
    })
}

/// Whether each of the two choices is marked as the one in use, English first.
fn checked(html: &str) -> Vec<bool> {
    html.split("role=\"radio\"")
        .skip(1)
        .map(|rest| {
            let own = rest.split("</button>").next().unwrap_or_default();
            own.contains("aria-checked=\"true\"")
        })
        .collect()
}

#[test]
fn the_language_page_names_each_language_in_its_own_language_and_marks_the_one_in_use() {
    let html = Run::at(language_page(LanguageNote::None)).html();
    assert_eq!(html.matches("role=\"radio\"").count(), 2, "{html}");
    assert!(html.contains("Choose the language of Pigeon Swarm on this device."));
    let english = html.find("Menus, messages and notices in English.");
    let spanish = html.find("Menus, messages and notices in Spanish.");
    assert!(english < spanish && english.is_some(), "{html}");
    assert!(html.contains(">Español<"), "{html}");
    assert_eq!(checked(&html), [true, false], "{html}");
    // One press changes the app: there is no Save button on this page.
    assert!(!html.contains(">Save<"), "{html}");
}

#[test]
fn the_menu_puts_language_after_privacy_and_both_pages_open_from_it() {
    let mut run = Run::at(settings_page(loaded(space(40, None))));
    let html = run.html();
    let privacy = html.find(">Privacy<").expect("privacy item");
    let language = html.find(">Language<").expect("language item");
    assert!(privacy < language, "{html}");
    assert!(html.contains("Message history"), "{html}");
    assert!(run.press(ShellControl::PageLanguage));
    assert_eq!(run.model().settings.expect("open").page, Page::Language);
    assert!(run.html().contains("App language"));
    assert!(run.press(ShellControl::PagePrivacy));
    assert_eq!(run.model().settings.expect("open").page, Page::Privacy);
    assert!(run.html().contains("Message history"));
}

#[test]
fn one_press_on_spanish_writes_the_choice_first_and_changes_the_whole_app() {
    let kept = store(true);
    let mut run = run_with(language_page(LanguageNote::None), &kept);
    assert!(run.press(ShellControl::ChooseSpanish));
    assert_eq!(kept.writes.get(), 1);
    let html = run.html();
    assert!(html.contains("Idioma de la aplicación"), "{html}");
    assert!(html.contains("Ajustes de usuario"), "{html}");
    assert!(
        html.contains("Idioma: Español. Guardado en este dispositivo."),
        "{html}"
    );
    assert_eq!(checked(&html), [false, true], "{html}");
    // The saved line sits above the two radio cards, in the card of the page.
    let saved = html.find("Idioma: Español. Guardado en este dispositivo.");
    let first_radio = html.find("role=\"radio\"");
    assert!(saved < first_radio && saved.is_some(), "{html}");
    assert_eq!(
        run.model().settings.expect("open").language,
        LanguageNote::Saved(Language::SPANISH)
    );
}

#[test]
fn a_choice_that_cannot_be_written_keeps_the_language_and_says_so() {
    let kept = store(false);
    let mut run = run_with(language_page(LanguageNote::None), &kept);
    assert!(run.press(ShellControl::ChooseSpanish));
    assert_eq!(kept.writes.get(), 1);
    let html = run.html();
    // The page stays in English and the radio does not move.
    assert!(html.contains("App language"), "{html}");
    assert!(html.contains("The language was not changed"), "{html}");
    assert_eq!(checked(&html), [true, false], "{html}");
    // The notice sits above the two radio cards, next to the card that was pressed.
    let notice = html.find("The language was not changed");
    let first_radio = html.find("role=\"radio\"");
    assert!(notice < first_radio && notice.is_some(), "{html}");
    assert!(!html.contains("Idioma"), "{html}");
    assert_eq!(
        run.model().settings.expect("open").language,
        LanguageNote::NotChanged
    );
}

#[test]
fn a_read_of_the_chats_that_is_due_starts_with_the_choice_and_is_answered() {
    for works in [true, false] {
        let mut start = language_page(LanguageNote::None);
        start.chats.due = true;
        let mut run = run_with(start, &store(works));
        assert!(run.press(ShellControl::ChooseSpanish));
        run.page.redraw();
        let reads = run
            .chat
            .calls()
            .into_iter()
            .filter(|call| matches!(call, ChatCall::Chats(..)))
            .count();
        assert_eq!(reads, 1, "{works}");
        let chats = run.model().chats;
        assert!(!chats.due && !chats.loading, "{chats:?}");
    }
}

#[test]
fn a_press_on_the_language_in_use_is_saved_too() {
    // Nothing was saved before, or the last write failed and says so.
    for before in [LanguageNote::None, LanguageNote::NotChanged] {
        let kept = store(true);
        let mut run = run_with(language_page(before), &kept);
        assert!(run.press(ShellControl::ChooseEnglish));
        assert_eq!(kept.writes.get(), 1, "{before:?}");
        assert_eq!(
            run.model().settings.expect("open").language,
            LanguageNote::Saved(Language::ENGLISH),
            "{before:?}"
        );
        let html = run.html();
        assert!(
            html.contains("Language: English. Saved on this device."),
            "{html}"
        );
        assert!(!html.contains("The language was not changed"), "{html}");
        assert_eq!(checked(&html), [true, false], "{html}");
    }
}

/// The settings file of a profile folder, as the place that keeps the choice.
struct SettingsFile(PathBuf);

impl LanguageStore for SettingsFile {
    fn keep(&self, language: Language) -> Result<(), NotKept> {
        let chosen = Chosen::ALL
            .into_iter()
            .find(|chosen| chosen.tag() == language.tag())
            .ok_or(NotKept)?;
        settings::save_language(&self.0, chosen).map_err(|_| NotKept)
    }
}

/// The language that the settings file in `folder` names.
fn saved_in(folder: &Path) -> Option<Language> {
    let settings = settings::load(folder).expect("the file loads");
    let chosen = settings.language()?;
    Language::from_tag(chosen.tag())
}

#[test]
fn the_language_in_use_stays_after_a_press_on_it_when_the_system_has_another_one() {
    let guard = private_tempdir().expect("a private folder");
    let folder = std::fs::canonicalize(guard.path()).expect("resolved");
    assert_eq!(saved_in(&folder), None);
    let place: Rc<dyn LanguageStore> = Rc::new(SettingsFile(folder.clone()));
    let mut run = run_over(language_page(LanguageNote::None), &place);
    assert!(run.press(ShellControl::ChooseEnglish));

    // With nothing saved, a system in Spanish would open the app in Spanish.
    let system = Language::from_locales(["es_ES.UTF-8"]);
    assert_eq!(system, Language::SPANISH);
    let saved = saved_in(&folder);
    assert_eq!(saved, Some(Language::ENGLISH));
    assert_eq!(start_language(saved), Language::ENGLISH);
}

#[test]
fn the_choice_goes_back_to_english_the_same_way() {
    let kept = store(true);
    let mut run = run_with(language_page(LanguageNote::None), &kept);
    assert!(run.press(ShellControl::ChooseSpanish));
    assert!(run.press(ShellControl::ChooseEnglish));
    assert_eq!(kept.writes.get(), 2);
    let html = run.html();
    assert!(
        html.contains("Language: English. Saved on this device."),
        "{html}"
    );
    assert_eq!(checked(&html), [true, false], "{html}");
}

#[test]
fn the_shell_without_a_store_in_its_context_keeps_the_choice_for_the_run() {
    let mut run = Run::at(language_page(LanguageNote::None));
    assert!(run.press(ShellControl::ChooseSpanish));
    assert!(run.html().contains("Idioma de la aplicación"));
}

#[test]
fn a_page_opened_on_the_account_with_two_contacts_keeps_the_side_column_in_the_new_language() {
    // The side column is drawn by the same shell: the switch reaches every part.
    let mut run = Run::at(changed(open_with_two(), |shell| {
        shell.settings = language_page(LanguageNote::None).settings;
    }));
    assert!(run.press(ShellControl::ChooseSpanish));
    assert!(run.html().contains("Volver a los chats"));
}
