// SPDX-License-Identifier: AGPL-3.0-only
//! The shell in a page, over the chat double: what each state draws, what
//! each control does, what the page listens for, the quit, and the planted
//! payloads of every text slot.

mod accessibility;
mod account;
mod add;
mod alias;
mod alike;
mod away;
mod chat_controls;
mod chats;
mod contact_devices;
mod conversation;
mod delete;
mod details;
mod device_name;
mod devices;
mod dialogs;
mod drafts;
mod grouping;
mod history;
mod keyboard;
mod language;
mod language_page;
mod listeners;
mod local_name;
mod lock;
mod names;
mod news;
mod node_account;
mod node_copy;
mod nodes;
mod official;
mod own_node;
mod password;
mod payloads;
mod previews;
mod profile;
mod quit;
mod render;
mod requests;
mod saved_nodes;
mod second_send;
mod security;
mod strangers;
mod stream;
mod unreadable_chats;
mod unsaved;
mod unsent;
mod username;
mod variants;
mod waits;
mod who;
mod wiring;

use std::cell::{Cell, RefCell};
use std::rc::Rc;

use dioxus::core::Mutation;
use dioxus::prelude::*;
use pigeon_platform::utc_offset::UtcOffset;

use super::card_column::CopyKeys;
use super::handlers::ShellControl;
use super::{ChatHandle, NowHandle, OffsetHandle, ShellView};
use crate::app::{ASSETS, STYLESHEET_PATH};
use crate::model::first_run::LockNote;
use crate::model::first_run::strings::Notice;
use crate::model::shell::{Link, Names, Outcome, Shell, ShellEvent, Stored};
use crate::port::chat::{
    ChatBackend, ContactPage, ContactsCursor, Findable, HistoryFault, HistoryPosition,
    HistorySlice, LinkState, Me, StartReport,
};
use crate::port::choice::ChoiceStore;
use crate::port::doubles::chat::{ChatDouble, ChatScript, contact, me, names_of, own_name};
use crate::port::first_run::Tier;
use crate::port::language::NotKept;
use crate::screens::notices::tests::UnderNews;
use crate::test_probes::{Page, english, user, without_comments};
use crate::text::first_run::start_line::StartLine;
use crate::text::look::Line;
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

/// The style sheet of the client, without its comments.
fn sheet() -> String {
    let asset = ASSETS
        .iter()
        .find(|asset| asset.path == STYLESHEET_PATH)
        .expect("the sheet is an asset");
    without_comments(std::str::from_utf8(asset.bytes).expect("the sheet is text"))
}

/// The shell in a page, over a chat double.
struct Run {
    /// The page.
    page: Page,
    /// The chat backend of the page.
    chat: Rc<ChatDouble>,
    /// The model as the page last drew it.
    seen: Rc<RefCell<Shell>>,
    /// The model of the page, to hand it an event.
    shell: Rc<Cell<Option<Signal<Shell>>>>,
    /// What the shell told the app each time the account was locked.
    locked: Rc<RefCell<Vec<LockNote>>>,
}

impl Run {
    /// The controls with a form of their own that the page shows now.
    fn shown(&self) -> Vec<ShellControl> {
        self.page.shown(&ShellControl::FIXED, ShellControl::form)
    }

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
        let words = (catalogue, language);
        Self::drawn(
            start,
            script,
            tier,
            offset,
            words,
            false,
            StartLine::Program,
        )
    }

    /// The shell at `start` in `language`, on the system whose start line is
    /// `line`.
    fn on_system(start: Shell, language: Language, line: StartLine) -> Self {
        let words = (crate::test_probes::catalogue().0, language);
        let tier = Some(Tier::SystemLogin);
        Self::drawn(start, held(), tier, UtcOffset::UTC, words, false, line)
    }

    /// The shell at `start` in `language`, in the window where a change of the
    /// own devices just came.
    fn under_news(start: Shell, language: Language) -> Self {
        let catalogue = crate::test_probes::catalogue().0;
        let tier = Some(Tier::SystemLogin);
        Self::drawn(
            start,
            held(),
            tier,
            UtcOffset::UTC,
            (catalogue, language),
            true,
            StartLine::Program,
        )
    }

    /// The page of every way above. `under_news`: in the window, where a change
    /// just came.
    fn drawn(
        start: Shell,
        script: ChatScript,
        tier: Option<Tier>,
        offset: UtcOffset,
        (catalogue, language): (Rc<Catalogue>, Language),
        under_news: bool,
        line: StartLine,
    ) -> Self {
        let start = with_names(start);
        let chat = Rc::new(ChatDouble::new(script));
        let seen = Rc::new(RefCell::new(start.clone()));
        let locked = Rc::new(RefCell::new(Vec::new()));
        let held = Rc::new(Cell::new(None));
        let mut page = Page::open_in(catalogue, language, {
            let (chat, seen, locked) = (Rc::clone(&chat), Rc::clone(&seen), Rc::clone(&locked));
            let held = Rc::clone(&held);
            move || {
                let port: Rc<dyn ChatBackend> = chat.clone();
                use_context_provider(|| ChatHandle(port));
                use_context_provider(|| OffsetHandle::fixed(offset));
                use_context_provider(|| NowHandle(now));
                use_context_provider(|| CopyKeys::Control);
                use_context_provider(|| line);
                let shell = use_signal(|| start.clone());
                held.set(Some(shell));
                seen.replace(shell.read().clone());
                let on_locked = {
                    let locked = Rc::clone(&locked);
                    Callback::new(move |note| locked.borrow_mut().push(note))
                };
                let view = rsx! {
                    ShellView { shell, tier, on_locked }
                };
                if under_news {
                    rsx! { UnderNews { {view} } }
                } else {
                    view
                }
            }
        });
        page.redraw();
        Self {
            page,
            chat,
            seen,
            shell: held,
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

    /// The shell at `start`, drawn in `language`.
    fn speaking(start: Shell, language: Language) -> Self {
        let catalogue = crate::test_probes::catalogue().0;
        let tier = Some(Tier::SystemLogin);
        Self::in_language(start, held(), tier, UtcOffset::UTC, catalogue, language)
    }

    /// Hands the model `event`, which it must take, and draws. Returns the
    /// changes the window would apply. No effect of the event is performed.
    #[track_caller]
    fn apply(&mut self, event: ShellEvent) -> Vec<Mutation> {
        let mut shell = self.shell.get().expect("the page was drawn");
        self.page.change(move || {
            let outcome = shell.write().apply(event);
            assert!(matches!(outcome, Outcome::Moved(_)), "{outcome:?}");
        })
    }

    /// Hands the model `answer` for the read of the open chat that runs, as
    /// [`Shell::page_answer`] makes it, and draws, as [`Run::apply`] does.
    #[track_caller]
    fn page_comes(
        &mut self,
        older: Option<HistoryPosition>,
        answer: Result<HistorySlice, HistoryFault>,
    ) -> Vec<Mutation> {
        let mut shell = self.shell.get().expect("the page was drawn");
        self.page.change(move || {
            let mut shell = shell.write();
            let event = shell.page_answer(older, answer);
            let outcome = shell.apply(event);
            assert!(matches!(outcome, Outcome::Moved(_)), "{outcome:?}");
        })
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

/// `start` with the names of its own rows, as an open account knows them, unless
/// the test gave it names or it read nothing yet.
fn with_names(mut start: Shell) -> Shell {
    if start.stored == Stored::Read && start.names == Names::unread() {
        start.names = Names::of(names_of(&start.held()));
    }
    start
}

/// A place that keeps a choice of the settings, or fails to.
struct ChoiceDouble<T> {
    value: Cell<T>,
    works: bool,
}

impl<T> ChoiceDouble<T> {
    fn new(value: T, works: bool) -> Rc<Self> {
        let value = Cell::new(value);
        Rc::new(Self { value, works })
    }
}

impl<T: Copy> ChoiceStore<T> for ChoiceDouble<T> {
    fn value(&self) -> T {
        self.value.get()
    }

    fn keep(&self, value: T) -> Result<(), NotKept> {
        if !self.works {
            return Err(NotKept);
        }
        self.value.set(value);
        Ok(())
    }
}

/// A script whose runtime keeps running with no event.
fn held() -> ChatScript {
    ChatScript {
        hold: true,
        ..ChatScript::opened()
    }
}

/// `shell` after `change`.
fn changed(mut shell: Shell, change: impl FnOnce(&mut Shell)) -> Shell {
    change(&mut shell);
    shell
}

/// The shell of an open account of `me`, with `rows`.
fn open_with(me: Me, rows: Vec<crate::port::chat::ContactLine>, unreadable: usize) -> Shell {
    let mut shell = Shell::new();
    shell.link = Link::Open(LinkState::Connected);
    shell.stored = Stored::Read;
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
        chats: Ok(Box::default()),
    }
}
