// SPDX-License-Identifier: AGPL-3.0-only
//! The last message of each chat in the list: how its text is drawn, what is
//! left of a row when the person hides the messages, and the switch.

use std::cell::Cell;
use std::rc::Rc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::SystemTime;

use dioxus::prelude::*;
use pigeon_platform::utc_offset::{LocalOffset, UtcOffset};

use super::chats::{every_delivery, heard, row_at, with_chats, wrote};
use super::history::{loaded, settings_page, space};
use super::requests::chosen_with;
use super::strangers::switch_named;
use super::{NOW_MS, Run, changed, held, say};
use crate::model::shell::{Shell, Texts};
use crate::port::chat::{ChatBackend, ChatPage, ChatRowLine, Delivery, RequestTrust};
use crate::port::doubles::chat::{ChatDouble, ChatScript, request_texts};
use crate::port::first_run::Tier;
use crate::port::language::NotKept;
use crate::port::previews::PreviewStore;
use crate::screens::shell::handlers::ShellControl;
use crate::screens::shell::side::last_line;
use crate::screens::shell::{ChatHandle, OffsetHandle, PreviewsHandle, ShellScreen, ShellView};
use crate::test_probes::{Page as TestPage, english, escaped};
use crate::text::requests::setting::NOT_SAVED;

/// A message that is in no text of ours.
const SAID: &str = "Zorro sale a las nueve";

/// The list with the chats `rows`, where the person hides the messages.
fn hidden(rows: Vec<ChatRowLine>) -> Shell {
    with_chats(rows).with_previews(false)
}

#[test]
fn a_text_that_turns_the_direction_stays_in_its_isolate_without_the_controls() {
    let text = "ok \u{202e}gnp.exe\u{2069}\u{2066} \u{2028}bye";
    let html = Run::at(with_chats(vec![heard(text)])).html();
    let row = row_at(&html, 0);
    let from = row.find("<span class=\"chat-row-preview\"><bdi>");
    let shown = &row[from.expect("the message in an isolate")..];
    let shown = shown.split("</bdi>").next().unwrap_or_default();
    assert!(shown.contains("gnp.exe"), "{shown}");
    for control in ['\u{202e}', '\u{2066}', '\u{2069}', '\u{2028}'] {
        assert!(!shown.contains(control), "{control:?}: {shown:?}");
    }
}

#[test]
fn a_message_of_many_lines_is_one_line_and_a_longer_one_says_that_it_goes_on() {
    let mut row = heard("one\ntwo\r\nthree");
    row.last.cut = true;
    let html = Run::at(with_chats(vec![row])).html();
    assert!(
        row_at(&html, 0).contains("<bdi>one two  three</bdi>…</span>"),
        "{html}"
    );
}

#[test]
fn a_hidden_message_leaves_the_name_and_the_number_of_new_ones() {
    let row = ChatRowLine {
        unread: 3,
        ..heard(SAID)
    };
    let shown = Run::at(with_chats(vec![row.clone()])).html();
    assert!(shown.contains(SAID) && shown.contains("chat-row-time"));

    let html = Run::at(hidden(vec![row])).html();
    let row = row_at(&html, 0);
    assert!(!html.contains(SAID), "{html}");
    assert!(!html.contains("chat-row-time"), "{html}");
    assert!(!html.contains("chat-row-preview"), "{html}");
    assert!(row.contains("<bdi>Bruno</bdi>"), "{row}");
    assert!(row.contains(">3<"), "{row}");
}

#[test]
fn a_hidden_message_still_says_when_an_own_one_may_not_have_arrived() {
    for (state, words, ..) in every_delivery() {
        let html = Run::at(hidden(vec![wrote(state)])).html();
        let row = row_at(&html, 0);
        assert!(!row.contains("See you"), "{state:?}: {row}");
        assert!(!row.contains("chat-row-time"), "{state:?}: {row}");
        let said = row.contains(&escaped(&say(words)));
        assert_eq!(said, state != Delivery::Sent, "{state:?}: {row}");
    }
}

/// A zone that counts how often a time is asked for.
#[derive(Default)]
struct CountedZone(AtomicUsize);

impl LocalOffset for CountedZone {
    fn offset_at(&self, _instant: SystemTime) -> UtcOffset {
        self.0.fetch_add(1, Ordering::Relaxed);
        UtcOffset::UTC
    }
}

#[test]
fn for_a_hidden_message_no_text_and_no_time_is_prepared() {
    let mut rows = vec![heard(SAID)];
    rows.extend(every_delivery().into_iter().map(|(state, ..)| wrote(state)));
    for row in rows {
        let state = row.last.delivery;
        let column = with_chats(vec![row]).column();
        let zone = CountedZone::default();
        let line = |previews| last_line(&column.rows[0], &english(), &zone, None, previews);
        let (last, own) = line(false);
        assert_eq!(last, None, "{state:?}");
        assert_eq!(zone.0.load(Ordering::Relaxed), 0, "{state:?}");
        // The state of an own message is read all the same.
        let in_doubt = state.is_some_and(|state| state != Delivery::Sent);
        assert_eq!(own.is_some(), in_doubt, "{state:?}");
        // The control: a message that shows has both.
        assert!(line(true).0.is_some(), "{state:?}");
        assert!(zone.0.load(Ordering::Relaxed) > 0, "{state:?}");
    }
}

#[test]
fn a_request_shows_no_part_of_its_message_in_the_list() {
    for previews in [true, false] {
        let texts = Texts::Held(request_texts(&[(NOW_MS, SAID)]));
        let shell = chosen_with(RequestTrust::NotCompared, texts).with_previews(previews);
        let html = Run::at(shell).html();
        // The control: the open request shows it, in the main pane.
        let (side, main) = html.split_once("<main").expect("the main pane");
        assert!(main.contains(SAID), "{html}");
        assert!(!side.contains(SAID), "{side}");
        assert!(!side.contains("chat-row-time"), "{side}");
    }
}

/// A place that keeps the choice, or fails to.
struct Store {
    shown: Cell<bool>,
    works: bool,
}

impl Store {
    fn new(shown: bool, works: bool) -> Rc<Self> {
        let shown = Cell::new(shown);
        Rc::new(Self { shown, works })
    }
}

impl PreviewStore for Store {
    fn shown(&self) -> bool {
        self.shown.get()
    }

    fn keep(&self, shown: bool) -> Result<(), NotKept> {
        if !self.works {
            return Err(NotKept);
        }
        self.shown.set(shown);
        Ok(())
    }
}

/// The privacy page over the chat with Bruno, in a window that keeps the choice
/// in `store`.
fn run_with(store: &Rc<Store>) -> Run {
    let start = changed(settings_page(loaded(space(40, None))), |shell| {
        shell.chats.rows = vec![heard(SAID)];
    })
    .with_previews(store.shown());
    let chat = Rc::new(ChatDouble::new(held()));
    let seen = Rc::new(std::cell::RefCell::new(start.clone()));
    let mut page = TestPage::open({
        let (chat, seen, store) = (Rc::clone(&chat), Rc::clone(&seen), Rc::clone(store));
        move || {
            let port: Rc<dyn ChatBackend> = chat.clone();
            use_context_provider(|| ChatHandle(port));
            use_context_provider(|| OffsetHandle::fixed(UtcOffset::UTC));
            use_context_provider(|| PreviewsHandle(store.clone()));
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

/// Whether the switch of the last messages is on in `html`.
#[track_caller]
fn is_on(html: &str) -> bool {
    let tag = switch_named(html, "previews-title").expect("the switch");
    assert!(tag.contains("aria-describedby=\"previews-text\""), "{tag}");
    tag.contains("aria-checked=\"true\"")
}

#[test]
fn the_switch_hides_the_messages_and_shows_them_again() {
    let store = Store::new(true, true);
    let mut run = run_with(&store);
    assert!(is_on(&run.html()));
    for shown in [false, true] {
        assert!(run.press(ShellControl::Previews));
        assert_eq!(store.shown(), shown);
        let html = run.html();
        assert_eq!(is_on(&html), shown, "{html}");
        assert!(!html.contains(&say(NOT_SAVED)), "{html}");
        assert_eq!(run.model().previews.shown, shown);
    }
}

#[test]
fn a_choice_that_was_not_written_says_so_and_changes_nothing() {
    let store = Store::new(true, false);
    let mut run = run_with(&store);
    assert!(run.press(ShellControl::Previews));
    let html = run.html();
    assert!(is_on(&html), "{html}");
    assert!(html.contains(&say(NOT_SAVED)), "{html}");
    assert!(run.model().previews.shown);
}

#[test]
fn a_new_shell_after_a_lock_starts_from_the_choice_that_was_kept() {
    for shown in [true, false] {
        let store = Store::new(shown, true);
        let chat = Rc::new(ChatDouble::new(ChatScript {
            chats: Ok(ChatPage {
                rows: vec![heard(SAID)],
                ..ChatPage::default()
            }),
            ..held()
        }));
        let mut page = TestPage::open(move || {
            let port: Rc<dyn ChatBackend> = chat.clone();
            use_context_provider(|| ChatHandle(port));
            use_context_provider(|| OffsetHandle::fixed(UtcOffset::UTC));
            use_context_provider(|| PreviewsHandle(store.clone()));
            rsx! {
                ShellScreen { tier: Some(Tier::SystemLogin) }
            }
        });
        page.redraw();
        let html = page.html();
        assert!(html.contains("<bdi>Bruno</bdi>"), "{html}");
        assert_eq!(html.contains("chat-row-time"), shown, "{html}");
    }
}
