// SPDX-License-Identifier: AGPL-3.0-only
//! The shell in a page, over the chat double: what each state draws, what
//! each control does, what the page listens for, the quit, and the planted
//! payloads of every text slot.

mod account;
mod add;
mod alias;
mod chats;
mod conversation;
mod delete;
mod details;
mod devices;
mod dialogs;
mod drafts;
mod history;
mod language;
mod language_page;
mod listeners;
mod local_name;
mod lock;
mod names;
mod nodes;
mod own_node;
mod payloads;
mod profile;
mod quit;
mod render;
mod requests;
mod username;
mod variants;
mod wiring;

use std::cell::{Cell, RefCell};
use std::rc::Rc;

use dioxus::prelude::*;
use pigeon_platform::utc_offset::UtcOffset;

use super::handlers::ShellControl;
use super::{ChatHandle, NowHandle, OffsetHandle, ShellView};
use crate::model::first_run::LockNote;
use crate::model::first_run::strings::Notice;
use crate::model::shell::strings::Line;
use crate::model::shell::{Link, Shell};
use crate::port::chat::{
    ChatBackend, ChatPage, ContactPage, ContactsCursor, Findable, LinkState, Me, StartReport,
};
use crate::port::doubles::chat::{ChatDouble, ChatScript, contact, me, own_name};
use crate::port::first_run::Tier;
use crate::test_probes::{Page, english, user};
use crate::text::{Catalogue, Key, Language, NoArgs, Part};

/// The time of the tests: 12 November 2026, 18:30 UTC.
const NOW_MS: u64 = 1_794_508_200_000;

thread_local! {
    /// What the clock of the tests says. It stands at [`NOW_MS`] until a test
    /// moves it.
    static CLOCK_MS: Cell<u64> = const { Cell::new(NOW_MS) };
}

/// The clock of the tests.
fn now() -> std::time::SystemTime {
    std::time::SystemTime::UNIX_EPOCH + std::time::Duration::from_millis(CLOCK_MS.get())
}

/// The English clock of `time_ms` in the zone `offset`.
fn said_clock(time_ms: u64, offset: UtcOffset) -> String {
    let clock = crate::model::shell::time::clock(time_ms, offset);
    english()
        .words(crate::text::shell::time::CLOCK, &clock)
        .to_string()
}

/// The English day line of `time_ms` in the zone `offset`.
fn said_day(time_ms: u64, offset: UtcOffset) -> String {
    let day = crate::model::shell::time::day_line(time_ms, offset);
    english()
        .words(crate::text::shell::time::DAY, &day)
        .to_string()
}

/// The English of a message with no name.
fn say(key: Key<NoArgs>) -> String {
    english().plain(key).to_string()
}

/// The English of a line as the page draws it: the words escaped, the name
/// in its own isolate.
fn drawn(line: Line, name: &str) -> String {
    match line {
        Line::Plain(key) => crate::test_probes::escaped(&say(key)),
        Line::Named(key) => english()
            .sentence(key, &crate::text::Named, &[user(name)])
            .iter()
            .map(|part| match part {
                Part::Words(words) => crate::test_probes::escaped(words.as_str()),
                Part::Name(text) => {
                    format!("<bdi>{}</bdi>", crate::test_probes::escaped(text.as_str()))
                }
            })
            .collect(),
    }
}

/// The English title and sentence of a notice with no name.
fn notice_said(notice: Notice) -> (String, String) {
    (say(notice.title), say(notice.text))
}

/// The shell in a page, over a chat double.
struct Run {
    /// The page.
    page: Page,
    /// The chat backend of the page.
    chat: Rc<ChatDouble>,
    /// The model as the page last drew it.
    seen: Rc<RefCell<Shell>>,
    /// What the shell told the app each time the account was locked.
    locked: Rc<RefCell<Vec<LockNote>>>,
}

impl Run {
    /// The shell at `start`, over a double that answers from `script`, on a
    /// device of `tier`.
    fn with(start: Shell, script: ChatScript, tier: Option<Tier>) -> Self {
        Self::in_zone(start, script, tier, UtcOffset::UTC)
    }

    /// As [`Run::with`], on a device whose local time is `offset` from UTC.
    fn in_zone(start: Shell, script: ChatScript, tier: Option<Tier>, offset: UtcOffset) -> Self {
        let catalogue = crate::test_probes::catalogue().0;
        Self::in_language(start, script, tier, offset, catalogue, Language::DEFAULT)
    }

    /// As [`Run::in_zone`], drawn with the messages of `catalogue` in
    /// `language`.
    fn in_language(
        start: Shell,
        script: ChatScript,
        tier: Option<Tier>,
        offset: UtcOffset,
        catalogue: Rc<Catalogue>,
        language: Language,
    ) -> Self {
        let chat = Rc::new(ChatDouble::new(script));
        let seen = Rc::new(RefCell::new(start.clone()));
        let locked = Rc::new(RefCell::new(Vec::new()));
        let mut page = Page::open_in(catalogue, language, {
            let (chat, seen, locked) = (Rc::clone(&chat), Rc::clone(&seen), Rc::clone(&locked));
            move || {
                let port: Rc<dyn ChatBackend> = chat.clone();
                use_context_provider(|| ChatHandle(port));
                use_context_provider(|| OffsetHandle::fixed(offset));
                use_context_provider(|| NowHandle(now));
                let shell = use_signal(|| start.clone());
                seen.replace(shell.read().clone());
                let on_locked = {
                    let locked = Rc::clone(&locked);
                    Callback::new(move |note| locked.borrow_mut().push(note))
                };
                rsx! {
                    ShellView { shell, tier, on_locked }
                }
            }
        });
        page.redraw();
        Self {
            page,
            chat,
            seen,
            locked,
        }
    }

    /// The shell from its start over a double whose account opens with no
    /// contact and no event, on a device with a system key store.
    fn new() -> Self {
        Self::with(Shell::new(), ChatScript::opened(), Some(Tier::SystemLogin))
    }

    /// The shell at `start`; the double opens nothing it is not asked to.
    fn at(start: Shell) -> Self {
        Self::with(start, held(), Some(Tier::SystemLogin))
    }

    /// The shell at `start`, on a device whose local time is `offset` from UTC.
    fn at_in_zone(start: Shell, offset: UtcOffset) -> Self {
        Self::in_zone(start, held(), Some(Tier::SystemLogin), offset)
    }

    /// Presses `control`. Returns `true` when the page stopped the navigation.
    fn press(&mut self, control: ShellControl) -> bool {
        let form = control.form().expect("a control with a fixed form");
        self.page.submit(form, &[])
    }

    /// The model as the page last drew it.
    fn model(&self) -> Shell {
        self.seen.borrow().clone()
    }

    /// The page as markup.
    fn html(&self) -> String {
        self.page.html()
    }
}

/// A script whose runtime keeps running with no event.
fn held() -> ChatScript {
    ChatScript {
        hold: true,
        ..ChatScript::opened()
    }
}

/// The shell of an open account of `me`, with `rows`.
fn open_with(me: Me, rows: Vec<crate::port::chat::ContactLine>, unreadable: usize) -> Shell {
    let mut shell = Shell::new();
    shell.link = Link::Open(LinkState::Connected);
    shell.me = Some(me);
    shell.contacts.rows = rows;
    shell.contacts.unreadable = unreadable;
    shell
}

/// The shell of the account of "Sam Rivera", open, with no contact.
fn open() -> Shell {
    open_with(me("Sam Rivera", "sam"), Vec::new(), 0)
}

/// The shell of the account of "Sam Rivera", open, with two contacts.
fn open_with_two() -> Shell {
    open_with(
        me("Sam Rivera", "sam"),
        vec![contact(1, "Ada"), contact(2, "Bruno")],
        0,
    )
}

/// The shell of the account of "Sam Rivera", open, with two contacts and a
/// page of the list behind them.
fn with_more() -> Shell {
    let mut shell = open_with_two();
    shell.contacts.more = Some(ContactsCursor::new(1));
    shell
}

/// The own person, with the username not published.
fn unpublished() -> Me {
    Me {
        username: Some(own_name("sam", Findable::NotPublished)),
        ..me("Sam Rivera", "sam")
    }
}

/// What the account opens with in a script: `me` and `rows`.
fn report(me: Me, rows: Vec<crate::port::chat::ContactLine>) -> StartReport {
    StartReport {
        me,
        contacts: ContactPage {
            rows,
            unreadable: 0,
            more: None,
        },
        chats: Ok(ChatPage::default()),
    }
}
