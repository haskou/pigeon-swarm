// SPDX-License-Identifier: AGPL-3.0-only
//! The accessibility page of the settings: the three choices of where a chat
//! names the sender, the press that changes the chat at once, and a choice that
//! could not be kept.

use std::cell::Cell;
use std::rc::Rc;

use dioxus::prelude::*;
use pigeon_platform::utc_offset::UtcOffset;

use super::conversation::{ada, chatting, read};
use super::history::{loaded, space};
use super::{Run, held, say};
use crate::model::shell::{KeepPage, Page, Shell};
use crate::port::chat::{ChatBackend, Direction, Trust};
use crate::port::doubles::chat::{ChatDouble, line};
use crate::port::first_run::Tier;
use crate::port::language::NotKept;
use crate::port::senders::{SenderPlace, SenderStore};
use crate::screens::shell::handlers::ShellControl;
use crate::screens::shell::{ChatHandle, OffsetHandle, SendersHandle, ShellView};
use crate::test_probes::{Page as TestPage, catalogue, escaped};
use crate::text::requests::setting::NOT_SAVED;
use crate::text::shell::accessibility as text;
use crate::text::{Language, Texts};

/// A place that keeps the choice, or fails to.
struct Store {
    place: Cell<SenderPlace>,
    works: bool,
}

impl SenderStore for Store {
    fn place(&self) -> SenderPlace {
        self.place.get()
    }

    fn keep(&self, place: SenderPlace) -> Result<(), NotKept> {
        if !self.works {
            return Err(NotKept);
        }
        self.place.set(place);
        Ok(())
    }
}

/// The accessibility page over the chat with Ada, who wrote two messages.
fn page() -> Shell {
    let lines = (0..2)
        .map(|place| line(place, Direction::Received, "hola", 1_000))
        .collect();
    let mut shell = chatting(ada(Trust::NotVerified), read(lines));
    shell.settings = Some(KeepPage {
        page: Page::Accessibility,
        ..loaded(space(40, None))
    });
    shell
}

/// The page in a window that keeps the choice in `store`.
fn run_with(store: &Rc<Store>) -> Run {
    let start = page().with_senders(store.place());
    let chat = Rc::new(ChatDouble::new(held()));
    let seen = Rc::new(std::cell::RefCell::new(start.clone()));
    let mut page = TestPage::open({
        let (chat, seen, store) = (Rc::clone(&chat), Rc::clone(&seen), Rc::clone(store));
        move || {
            let port: Rc<dyn ChatBackend> = chat.clone();
            use_context_provider(|| ChatHandle(port));
            use_context_provider(|| OffsetHandle::fixed(UtcOffset::UTC));
            use_context_provider(|| SendersHandle(store.clone()));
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
        place: Cell::default(),
        works,
    })
}

/// Whether each of the choices is marked as the one in use, in the order of the
/// page.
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
fn the_page_opens_from_the_menu_and_offers_the_three_places_with_the_last_in_use() {
    let mut run = Run::at(page());
    assert!(run.press(ShellControl::PageLanguage));
    assert!(run.press(ShellControl::PageAccessibility));
    let open = run.model().settings.expect("open").page;
    assert_eq!(open, Page::Accessibility);
    assert_eq!(checked(&run.html()), [false, false, true]);
}

#[test]
fn the_page_says_every_text_in_both_languages() {
    for language in [Language::ENGLISH, Language::SPANISH] {
        let html = Run::speaking(page(), language).html();
        let words = Texts::new(catalogue().0, language);
        for key in [
            text::TITLE,
            text::CARD,
            text::INTRO,
            text::EACH_TITLE,
            text::EACH_TEXT,
            text::FIRST_TITLE,
            text::FIRST_TEXT,
            text::LAST_TITLE,
            text::LAST_TEXT,
            text::GROUP,
            text::READER,
        ] {
            let said = escaped(words.plain(key).as_str());
            assert!(html.contains(&said), "{said}: {html}");
        }
    }
}

#[test]
fn one_press_writes_the_choice_and_the_open_chat_takes_it_at_once() {
    for (rank, place) in (0..).zip(SenderPlace::ALL) {
        let kept = store(true);
        let mut run = run_with(&kept);
        assert!(run.press(ShellControl::Senders(place)));
        assert_eq!(kept.place(), place);
        let html = run.html();
        let marked: Vec<bool> = (0..3).map(|one| one == rank).collect();
        assert_eq!(checked(&html), marked, "{html}");
        assert!(!html.contains(&say(NOT_SAVED)), "{html}");
        // Back in the chat, with no restart.
        assert!(run.press(ShellControl::SettingsBack));
        let html = run.html();
        let drawn = [
            html.matches("class=\"message-main\"").count(),
            html.matches("class=\"message-main tail\"").count(),
            html.matches("class=\"message-main bare\"").count(),
        ];
        let expected = match place {
            SenderPlace::Each => [2, 0, 0],
            SenderPlace::First => [1, 0, 1],
            SenderPlace::Last => [0, 1, 1],
        };
        assert_eq!(drawn, expected, "{place:?}: {html}");
    }
}

#[test]
fn a_choice_that_was_not_written_says_so_and_changes_nothing() {
    let kept = store(false);
    let mut run = run_with(&kept);
    assert!(run.press(ShellControl::Senders(SenderPlace::Each)));
    let html = run.html();
    assert!(html.contains(&say(NOT_SAVED)), "{html}");
    assert_eq!(checked(&html), [false, false, true], "{html}");
    assert_eq!(run.model().senders.place, SenderPlace::Last);
}
