// SPDX-License-Identifier: AGPL-3.0-only
//! The shell in a page, over the chat double: what each state draws, what
//! each control does, what the page listens for, the quit, and the planted
//! payloads of every text slot.

mod add;
mod conversation;
mod details;
mod listeners;
mod payloads;
mod quit;
mod render;
mod wiring;

use std::cell::RefCell;
use std::rc::Rc;

use dioxus::prelude::*;
use pigeon_platform::utc_offset::UtcOffset;

use super::handlers::ShellControl;
use super::{ChatHandle, OffsetHandle, ShellView};
use crate::model::shell::{Link, Shell};
use crate::port::chat::{
    ChatBackend, ContactPage, ContactsCursor, Findable, LinkState, Me, StartReport,
};
use crate::port::doubles::chat::{ChatDouble, ChatScript, contact, me};
use crate::port::first_run::Tier;
use crate::test_probes::Page;

/// The shell in a page, over a chat double.
struct Run {
    /// The page.
    page: Page,
    /// The chat backend of the page.
    chat: Rc<ChatDouble>,
    /// The model as the page last drew it.
    seen: Rc<RefCell<Shell>>,
}

impl Run {
    /// The shell at `start`, over a double that answers from `script`, on a
    /// device of `tier`.
    fn with(start: Shell, script: ChatScript, tier: Option<Tier>) -> Self {
        Self::in_zone(start, script, tier, UtcOffset::UTC)
    }

    /// As [`Run::with`], on a device whose local time is `offset` from UTC.
    fn in_zone(start: Shell, script: ChatScript, tier: Option<Tier>, offset: UtcOffset) -> Self {
        let chat = Rc::new(ChatDouble::new(script));
        let seen = Rc::new(RefCell::new(start.clone()));
        let mut page = Page::open({
            let (chat, seen) = (Rc::clone(&chat), Rc::clone(&seen));
            move || {
                let port: Rc<dyn ChatBackend> = chat.clone();
                use_context_provider(|| ChatHandle(port));
                use_context_provider(|| OffsetHandle::fixed(offset));
                let shell = use_signal(|| start.clone());
                seen.replace(shell.read().clone());
                rsx! {
                    ShellView { shell, tier }
                }
            }
        });
        page.redraw();
        Self { page, chat, seen }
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
        findable: Findable::NotPublished,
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
    }
}
