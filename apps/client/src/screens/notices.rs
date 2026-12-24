// SPDX-License-Identifier: AGPL-3.0-only
//! The notices about the own devices, over every screen of the window.
//!
//! [`NoticesHost`] is drawn around the first run, the shell and the screens of
//! a removed device alike. While a notice is open it covers the page, which
//! stays where it was and is inert: a draft, an open chat and a step to a node
//! go on behind it. While none is open and a change waits, a bar at the top of
//! the window says so. Neither has a control that closes it. A lock takes both
//! off the window with its first step.
//!
//! The bars are not read aloud. The window has a status region of its own for
//! that, with constant words only (`WindowNews`).
//!
//! No key answers a notice by habit: its heading takes the focus, Enter and
//! Escape do nothing there, and the answers take a press only some time after
//! they were drawn ([`crate::model::first_run::notices::ANSWER_WAIT`]).

use dioxus::prelude::*;

use super::first_run::{self, BackendHandle, Job};
use crate::components::action::{ActionButton, ActionForm};
use crate::components::button::ButtonKind;
use crate::components::dialog::{Covered, inert};
use crate::components::icon::{Icon, IconName, IconSize};
use crate::components::texts::texts;
use crate::model::first_run::notices::{ANSWER_WAIT, GuideFrom, OverPage, View};
use crate::model::first_run::strings::protection_banner;
use crate::model::first_run::{Event, FirstRun, Notices, NoticesEvent};
use crate::port::notices::{OwnAnswer, Unread};
use crate::text::arguments::Counted;
use crate::text::common::words as common;
use crate::text::notices::{bar, unreadable};
use crate::text::password::end;
use crate::text::removed::state;
use crate::text::{Key, Message, NoArgs};

pub mod change;
pub mod guide;

#[cfg(test)]
pub(crate) mod tests;

/// The id of the element that covers the page.
pub const NOTICES_ROOT: &str = "notices";

/// A control of the notices. Each one is the submit button of a form without a
/// field.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NoticeControl {
    /// "View now" in the bar.
    View,
    /// "Try again" after a list that could not be read.
    Retry,
    /// The link to the guide about an exposed seed.
    Guide,
    /// "Continue" or "Back" of the guide.
    LeaveGuide,
    /// "This was not me".
    NotMine,
    /// "I did this on another of my devices".
    Mine,
    /// "Decide later".
    Later,
}

impl NoticeControl {
    /// Every control.
    pub const ALL: [Self; 7] = [
        Self::View,
        Self::Retry,
        Self::Guide,
        Self::LeaveGuide,
        Self::NotMine,
        Self::Mine,
        Self::Later,
    ];

    /// The id of the form of this control.
    #[must_use]
    pub const fn form(self) -> &'static str {
        match self {
            Self::View => "notices-view",
            Self::Retry => "notices-retry",
            Self::Guide => "notices-guide",
            Self::LeaveGuide => "notices-guide-leave",
            Self::NotMine => "notices-not-mine",
            Self::Mine => "notices-mine",
            Self::Later => "notices-later",
        }
    }

    /// What a press of this control is for the model, on the answers drawn as
    /// `round`.
    #[must_use]
    pub const fn event(self, round: u64) -> NoticesEvent {
        match self {
            Self::View => NoticesEvent::ViewPressed,
            Self::Retry => NoticesEvent::RetryPressed,
            Self::Guide => NoticesEvent::GuidePressed,
            Self::LeaveGuide => NoticesEvent::GuideLeft,
            Self::NotMine => NoticesEvent::AnswerPressed {
                round,
                answer: OwnAnswer::NotMine,
            },
            Self::Mine => NoticesEvent::AnswerPressed {
                round,
                answer: OwnAnswer::Mine,
            },
            Self::Later => NoticesEvent::LaterPressed { round },
        }
    }
}

/// The way from a control to the model of the notices.
#[derive(Clone, Copy)]
pub(crate) struct NoticesDoor(Callback<NoticesEvent>);

impl NoticesDoor {
    /// Hands `event` to the model and starts what follows it.
    pub(crate) fn tell(self, event: NoticesEvent) {
        self.0.call(event);
    }
}

/// Whether the region of the window says that the password may have changed. The
/// shell tells it: a yes or a no, so no text gets there from it.
#[derive(Clone, Copy)]
pub(crate) struct PasswordNews(Signal<bool>);

impl PasswordNews {
    /// Takes `unseen`. The same answer again draws nothing, so nothing is read
    /// twice. A window that is closing takes none.
    pub(crate) fn tell(mut self, unseen: bool) {
        if self.0.try_peek().is_ok_and(|told| *told != unseen)
            && let Ok(mut told) = self.0.try_write()
        {
            *told = unseen;
        }
    }
}

/// What the notices draw over the page and above it, for the page under them.
#[derive(Clone, Copy)]
pub(crate) struct OverThisPage(pub(crate) ReadSignal<OverPage>);

/// The empty form of `control`, for the answers drawn as `round`. Its button
/// names this form.
#[component]
pub(crate) fn Fixed(control: NoticeControl, #[props(default)] round: u64) -> Element {
    let door = use_context::<NoticesDoor>();
    rsx! {
        ActionForm { id: control.form(), onsubmit: move |_| door.tell(control.event(round)) }
    }
}

/// The notices of the model `model` over the page `children`.
#[component]
pub fn NoticesHost(model: Signal<FirstRun>, children: Element) -> Element {
    let mut model = model;
    let backend = use_context::<BackendHandle>().0;
    let door = use_callback(move |event: NoticesEvent| {
        let job = Job::after(model.write().apply(Event::Notices(event)));
        first_run::start(model, &backend, job);
    });
    use_context_provider(|| NoticesDoor(door));
    let password = use_signal(|| false);
    use_context_provider(|| PasswordNews(password));

    let (notices, held, tier) = {
        let state = model.read();
        let session = state.session();
        (
            session.notices().clone(),
            session.account_number().is_some(),
            session.tier(),
        )
    };
    let covers = notices.covers();
    // Told while the page is drawn, so an open dialog asks for the focus in the
    // same batch of changes that takes `inert` from the page.
    let mut covered = use_signal(|| covers);
    use_context_provider(|| Covered(covered.into()));
    if *covered.peek() != covers {
        covered.set(covers);
    }
    // Told in the same way: the draw that changes it is the one in which a button
    // of the page can be off.
    let over_page = notices.over_page();
    let mut told = use_signal(|| over_page);
    use_context_provider(|| OverThisPage(told.into()));
    if *told.peek() != over_page {
        told.set(over_page);
    }
    rsx! {
        div { class: "app",
            WindowNews {
                change: notices.says_change(),
                unread: notices.says_unread(),
                password: !covers && password(),
            }
            div { class: "notice-bars",
                if !covers {
                    {bars(&notices)}
                }
            }
            div { class: "app-page", "inert": inert(covers), {children} }
            if covers {
                div { id: NOTICES_ROOT, class: "notices",
                    {first_run::top_row(protection_banner(tier))}
                    div { class: "stage",
                        main { class: "window", {opened(&notices)} }
                    }
                }
            }
            // The page of a lock has no control.
            if !notices.ended() {
                Fixed { control: NoticeControl::View }
                Fixed { control: NoticeControl::Retry }
                Fixed { control: NoticeControl::Guide }
                Fixed { control: NoticeControl::LeaveGuide }
            }
            // A removed device learns nothing more, and the app that is open on
            // one is being locked.
            if held && !notices.removed() {
                Listener {}
            }
        }
    }
}

/// What covers the page.
fn opened(notices: &Notices) -> Element {
    match notices.view() {
        View::Away => rsx! {},
        View::Change(drawn) => {
            let round = notices.round();
            rsx! {
                // One keyed item: a new drawing is a new card, so its heading
                // takes the focus and no press on the last one reaches it.
                for round in [round] {
                    change::ChangeCard {
                        key: "{round}",
                        drawn: drawn.clone(),
                        after: notices.after(&drawn.change),
                        round,
                    }
                }
                for round in [round] {
                    AnswerWait { key: "wait-{round}", round }
                }
            }
        }
        View::Guide(from) => rsx! {
            guide::SeedGuide { answered: *from == GuideFrom::Answer }
        },
    }
}

/// The status region of the window (point 11 of section 3 of the security rules
/// of the desktop client): that a change waits, that something cannot be read,
/// that the password may have changed, or nothing. It is in the page before its
/// words, so they are read aloud when they come. It takes no text, so no caller
/// can put a number, a name or a control in it.
#[component]
fn WindowNews(change: bool, unread: Option<Unread>, password: bool) -> Element {
    let words = texts();
    rsx! {
        div { class: "window-news for-assistive", role: "status",
            if change {
                p { "{words.plain(bar::SPOKEN)}" }
            }
            if let Some(unread) = unread {
                p { "{words.plain(title_of(unread))}" }
            }
            if password {
                p { "{words.plain(end::UNSURE_TITLE)}" }
            }
        }
    }
}

/// What says that `unread` cannot be read.
const fn title_of(unread: Unread) -> Key<NoArgs> {
    match unread {
        Unread::State => state::TITLE,
        Unread::Notices => unreadable::TITLE,
    }
}

/// The bars at the top of the window: how many changes wait, and that the list
/// cannot be read. The screens of a removed device say the second themselves.
fn bars(notices: &Notices) -> Element {
    let words = texts();
    let waiting = notices.waiting();
    rsx! {
        if waiting > 0 {
            Bar {
                text: words.words(bar::WAITING, &counted(waiting)),
                control: NoticeControl::View,
                label: words.plain(bar::VIEW),
            }
        }
        if let Some(unread) = notices.unread().filter(|_| !notices.removed()) {
            Bar {
                text: words.plain(title_of(unread)),
                control: NoticeControl::Retry,
                label: retry_label(notices.reading()),
                busy: notices.reading(),
            }
        }
    }
}

/// The words of "Try again", and what they say while the list is read.
pub(crate) fn retry_label(reading: bool) -> Message {
    let words = texts();
    words.plain(if reading {
        unreadable::READING
    } else {
        common::TRY_AGAIN
    })
}

/// `count` as the value of a message.
pub(super) fn counted(count: usize) -> Counted {
    Counted {
        count: u64::try_from(count).unwrap_or(u64::MAX),
    }
}

/// One line at the top of the window, with its one button.
#[component]
fn Bar(
    text: Message,
    control: NoticeControl,
    label: Message,
    #[props(default)] busy: bool,
) -> Element {
    rsx! {
        div { class: "notice-bar",
            Icon { name: IconName::Alert, size: IconSize::Px17 }
            p { class: "notice-bar-text", "{text}" }
            ActionButton {
                form: control.form(),
                kind: ButtonKind::Neutral,
                label,
                busy,
                small: true,
            }
        }
    }
}

/// Hands every change of the list to the model, from the moment an account is
/// open until it is closed.
#[component]
fn Listener() -> Element {
    let backend = use_context::<BackendHandle>().0;
    let door = use_context::<NoticesDoor>();
    use_hook(move || {
        spawn(async move {
            while let Some(read) = backend.next_changes().await {
                door.tell(NoticesEvent::Listed(read));
            }
        })
    });
    rsx! {}
}

/// Ends the wait of the answers drawn as `round`. It is gone with them.
#[component]
fn AnswerWait(round: u64) -> Element {
    let backend = use_context::<BackendHandle>().0;
    let door = use_context::<NoticesDoor>();
    use_hook(move || {
        spawn(async move {
            backend.pause(ANSWER_WAIT).await;
            door.tell(NoticesEvent::WaitOver { round });
        })
    });
    rsx! {}
}
