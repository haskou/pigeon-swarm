// SPDX-License-Identifier: AGPL-3.0-only
//! The message requests: the entry in the side column and the list. The panel
//! of a request is in [`request_panel`](super::request_panel).
//!
//! - The name of a sender is text the sender chose: cut to a fixed length,
//!   isolated, on a line of its own, and never in a title or a sentence. It is
//!   in no button but the row of the list, where it is an isolated element of
//!   its own. The account number is always beside it, and is said before it.
//! - A request says "Not confirmed" until its number was compared, and never
//!   that the sender is verified.
//! - The start of the first message is text of the sender too: cut to a fixed
//!   length, isolated, and beside the button of the row, never in it.
//! - A request that arrives changes the count and the list. It moves no page,
//!   and nothing is announced.

use dioxus::prelude::*;

use super::conversation::offset_at;
use super::handlers::{DeleteManyPress, ShellControl, StrangersPress, request_form};
use super::parts::{AccountLine, NotOfficialChip, SpokenAccount, Who};
use super::request_panel::Panel;
use super::{Desk, Fixed, OffsetHandle};
use crate::components::action::ActionButton;
use crate::components::avatar::{Avatar, AvatarSize, NamelessAvatar, initial_of};
use crate::components::button::{Button, ButtonKind};
use crate::components::chip::{Chip, ChipKind};
use crate::components::dialog::Opener;
use crate::components::icon::{Icon, IconName, IconSize};
use crate::components::note::{NoteKind, NoteLine, NoticeBox};
use crate::components::texts::texts;
use crate::components::untrusted::Untrusted;
use crate::components::user_colour::UserColour;
use crate::model::shell::official::is_sender_marked;
use crate::model::shell::strings::requests::{GONE, accepted, chip, counted, intro, list_fault};
use crate::model::shell::time::{Received, received};
use crate::model::shell::{Requests, RequestsPane, Said, Setting, Strangers};
use crate::port::chat::{Accepted, ContactName, MessageText, RequestLine, RequestTrust};
use crate::text::common::words as common;
use crate::text::names::cut_name;
use crate::text::requests::{accept, delete, entry, list, request, setting};
use crate::text::shell::time;
use crate::text::{Message, UserText};

/// "Message requests" over the chats of the side column, with how many wait.
/// It has no second line while that is not known, and it is off until the
/// store was read. `open` when the main pane shows the page.
#[component]
pub fn Entry(requests: Requests, open: bool) -> Element {
    let words = texts();
    let waiting = requests.waiting().map(|count| match count {
        0 => words.plain(entry::NONE),
        1.. => words.words(entry::COUNT, &counted(count)),
    });
    let state = if open { " open" } else { "" };
    rsx! {
        div { class: "requests-entry",
            button {
                r#type: "submit",
                class: "chat-row{state}",
                form: ShellControl::Requests.form(),
                disabled: !requests.known(),
                span { class: "requests-mark",
                    Icon { name: IconName::Inbox, size: IconSize::Px20 }
                }
                span { class: "requests-entry-words",
                    span { class: "requests-entry-title", "{words.plain(entry::TITLE)}" }
                    if let Some(waiting) = waiting {
                        span { class: "requests-entry-count", "{waiting}" }
                    }
                }
                Icon { name: IconName::Chevron, size: IconSize::Px16 }
            }
            Fixed { control: ShellControl::Requests }
        }
    }
}

/// The page: the list, and beside it the panel of the chosen request.
/// `strangers` is the setting that refuses strangers, and `deletable` says that
/// a chat has a history that can be deleted.
/// `covered` when the add flow lies over it: then the panel draws no
/// comparison, so no form of one is on the page twice. `speaks` says that the
/// status region of the page is here and not in a dialog. `today` is the local
/// day of now, as the side column takes it; `own` the own name as a sender sees
/// it; `shared` says that a contact has a name like the one of the chosen request.
#[component]
pub fn RequestsView(
    pane: RequestsPane,
    requests: Requests,
    strangers: Strangers,
    deletable: bool,
    covered: bool,
    speaks: bool,
    today: Option<u64>,
    own: Option<UserText>,
    shared: bool,
) -> Element {
    let words = texts();
    let rows = requests.rows().to_vec();
    let empty = requests.list.is_some() && rows.is_empty() && requests.unreadable() == 0;
    let first_read = requests.list.is_none() && requests.loading.is_some();
    let chosen_line = pane.chosen.as_ref().map(|chosen| chosen.line.clone());
    let full = pane.full_notice();
    rsx! {
        div { class: "requests",
            section { class: "requests-page",
                header { class: "requests-head",
                    h2 { class: "requests-title", "{words.plain(entry::TITLE)}" }
                    // A list with no row holds nothing that "Delete all" could delete.
                    if !rows.is_empty() {
                        Opener {
                            form: ShellControl::RequestDeleteMany(DeleteManyPress::All).form().unwrap_or_default(),
                            kind: ButtonKind::Neutral,
                            label: words.plain(list::DELETE_ALL),
                            small: true,
                        }
                        Fixed { control: ShellControl::RequestDeleteMany(DeleteManyPress::All) }
                    }
                }
                // It speaks of the people of the rows.
                if !rows.is_empty() {
                    p { class: "requests-intro", "{words.plain(intro(requests.any_compared()))}" }
                }
                p { class: "note info", role: "note",
                    Icon { name: IconName::Info, size: IconSize::Px17 }
                    span { class: "note-text", "{words.plain(list::NO_NOTIFY)}" }
                }
                if let Some(said) = pane.said {
                    SaidLine { said }
                }
                if let Some(fault) = requests.fault {
                    NoticeBox { notice: list_fault(fault) }
                    div {
                        ActionButton {
                            form: ShellControl::RequestsRetry.form().unwrap_or_default(),
                            kind: ButtonKind::Neutral,
                            label: words.plain(common::TRY_AGAIN),
                            busy: requests.loading.is_some(),
                        }
                    }
                    Fixed { control: ShellControl::RequestsRetry }
                }
                if first_read && requests.fault.is_none() {
                    p { class: "requests-loading", "{words.plain(list::LOADING)}" }
                }
                if empty && requests.fault.is_none() {
                    EmptyList { setting: strangers.read }
                }
                if !rows.is_empty() {
                    ul { class: "requests-list",
                        for (place, line) in rows.into_iter().enumerate() {
                            Row {
                                key: "{place}",
                                place,
                                open: chosen_line
                                    .as_ref()
                                    .is_some_and(|chosen| chosen.same_request(&line)),
                                first: pane.first(line.key()).cloned(),
                                line,
                                today,
                            }
                        }
                    }
                }
                if requests.unreadable() > 0 {
                    div { class: "requests-unreadable",
                        span { "{words.words(list::NOT_READABLE, &counted(requests.unreadable()))}" }
                        // Some of them no deletion can remove: they stay in the count.
                        if !requests.deletable().is_empty() {
                            Opener {
                                form: ShellControl::RequestDeleteMany(DeleteManyPress::Unreadable).form().unwrap_or_default(),
                                kind: ButtonKind::Neutral,
                                label: words.plain(list::DELETE_UNREADABLE),
                                small: true,
                            }
                            Fixed { control: ShellControl::RequestDeleteMany(DeleteManyPress::Unreadable) }
                        }
                    }
                }
                footer { class: "requests-privacy",
                    span { "{words.plain(list::PRIVACY_HINT)}" }
                    Button {
                        kind: ButtonKind::Link,
                        label: words.plain(list::PRIVACY_LINK),
                        form: ShellControl::Strangers(StrangersPress::Open).form(),
                    }
                    Fixed { control: ShellControl::Strangers(StrangersPress::Open) }
                }
            }
            if let Some(chosen) = pane.chosen {
                Panel { chosen: *chosen, full, deletable, covered, speaks, today, own, shared }
            }
        }
    }
}

/// The list with no request in it. While strangers are refused, or may be, it
/// does not say that one can appear; before that is known it says neither.
#[component]
fn EmptyList(setting: Setting) -> Element {
    let words = texts();
    rsx! {
        div { class: "requests-empty",
            span { class: "requests-empty-mark",
                Icon { name: IconName::Inbox, size: IconSize::Px28 }
            }
            h3 { class: "requests-title", "{words.plain(list::EMPTY_TITLE)}" }
            match setting {
                Setting::Known(false) => rsx! {
                    p { class: "requests-intro", "{words.plain(list::EMPTY_TEXT)}" }
                },
                Setting::Known(true) => rsx! {
                    p { class: "requests-intro", "{words.plain(list::EMPTY_REFUSING)}" }
                },
                Setting::Failed(_) => rsx! {
                    NoteLine { kind: NoteKind::Warn, text: words.plain(setting::NOT_READ) }
                },
                Setting::NotRead => rsx! {},
            }
        }
    }
}

/// What the last action came to.
#[component]
fn SaidLine(said: Said) -> Element {
    let words = texts();
    let done = match said {
        Said::Accepted(done) => {
            return rsx! {
                AcceptedLines { done }
            };
        }
        Said::Deleted => delete::DELETED,
        Said::Gone => {
            return rsx! {
                NoticeBox { notice: GONE }
            };
        }
        Said::DeletedMany(done) => {
            return rsx! {
                if done.deleted > 0 {
                    DoneLine { line: words.words(delete::DELETED_MANY, &counted(done.deleted)) }
                }
                if done.unreadable > 0 {
                    RestNote { count: done.unreadable }
                }
            };
        }
    };
    rsx! {
        DoneLine { line: words.plain(done) }
    }
}

/// An action that worked, here and in the other pages of the shell.
#[component]
pub(super) fn DoneLine(line: Message) -> Element {
    rsx! {
        p { class: "chat-done", role: "note",
            Icon { name: IconName::Check, size: IconSize::Px17 }
            span { "{line}" }
        }
    }
}

/// What an accept came to: the sender is a contact, and under it what did not
/// go as asked. A line whose fact is not true is left out.
#[component]
fn AcceptedLines(done: Accepted) -> Element {
    let words = texts();
    rsx! {
        DoneLine { line: words.plain(accepted(&done)) }
        if done.no_reply {
            BesideLine { line: words.plain(accept::ACCEPTED_NO_REPLY) }
        }
        if done.removed > 0 {
            BesideLine { line: words.words(accept::ACCEPTED_REMOVED, &counted(done.removed)) }
        }
        if done.not_kept {
            BesideLine { line: words.plain(request::NOT_KEPT) }
        }
    }
}

/// A plain note under the line of an accept, and on the card of a contact just
/// added.
#[component]
pub(super) fn BesideLine(line: Message) -> Element {
    rsx! {
        p { class: "note info", role: "note",
            Icon { name: IconName::Info, size: IconSize::Px17 }
            span { class: "note-text", "{line}" }
        }
    }
}

/// The requests that a deletion of many left: this device cannot read them.
#[component]
fn RestNote(count: usize) -> Element {
    let words = texts();
    let count = counted(count);
    rsx! {
        div { class: "note warn", role: "note",
            Icon { name: IconName::Alert, size: IconSize::Px17 }
            div { class: "note-words",
                p { class: "note-title", "{words.words(delete::REST_TITLE, &count)}" }
                p { class: "note-text", "{words.words(delete::REST_TEXT, &count)}" }
            }
        }
    }
}

/// The avatar of a sender: the initial of the name, or the mark of a person.
#[component]
pub(super) fn Mark(line: RequestLine, size: AvatarSize) -> Element {
    let colour = UserColour::of(line.account.bytes());
    match line.name {
        Some(name) => rsx! {
            Avatar { initial: initial_of(&UserText::new(name.text().to_owned())), size, colour }
        },
        None => rsx! {
            NamelessAvatar { size, colour }
        },
    }
}

/// The name the sender chose, cut and isolated, or "No name".
#[component]
pub(super) fn SenderName(name: Option<ContactName>) -> Element {
    match name {
        Some(name) => rsx! {
            span { class: "request-name",
                Untrusted { text: UserText::new(cut_name(name.text())) }
            }
        },
        None => rsx! {
            span { class: "request-name none", "{texts().plain(request::NO_NAME)}" }
        },
    }
}

/// The sender of the request `line` a question is about: the name as the list
/// writes it, or "No name", the account number and the chip.
#[component]
pub(super) fn SenderWho(line: RequestLine) -> Element {
    let words = texts();
    let label = line.name.is_some().then(|| words.plain(request::NAME_NOTE));
    let name = match &line.name {
        Some(name) => rsx! {
            Untrusted { text: UserText::new(cut_name(name.text())) }
        },
        None => rsx! {
            span { class: "no-name", "{words.plain(request::NO_NAME)}" }
        },
    };
    let marked = is_marked(&line);
    rsx! {
        Who {
            mark: rsx! {
                Mark { line: line.clone(), size: AvatarSize::Px40 }
            },
            label,
            name,
            number: line.number,
            RequestChip { trust: line.trust }
            if marked {
                NotOfficialChip {}
            }
        }
    }
}

/// Whether "Not official" stands at the name of the sender of `line`.
pub(super) fn is_marked(line: &RequestLine) -> bool {
    let name = line.name.as_ref();
    name.is_some_and(|name| is_sender_marked(line.trust, name))
}

/// The chip of a request: "Not confirmed", or "Number compared".
#[component]
pub(super) fn RequestChip(trust: RequestTrust) -> Element {
    let kind = match trust {
        RequestTrust::Compared => ChipKind::Ok,
        RequestTrust::NotCompared | RequestTrust::KeysChanged => ChipKind::Line,
    };
    rsx! {
        Chip { kind, label: texts().plain(chip(trust)) }
    }
}

/// When this device first saw the request, in its own local time, on the local
/// day `today`.
#[component]
pub(super) fn ReceivedLine(first_seen_ms: u64, today: Option<u64>) -> Element {
    let offsets = use_context::<OffsetHandle>().0;
    let words = texts();
    let offset = offset_at(&*offsets, first_seen_ms);
    let (label, when): (_, Message) = match received(first_seen_ms, offset, today) {
        Received::Today(clock) => (request::RECEIVED_TODAY, words.words(time::CLOCK, &clock)),
        Received::Yesterday(clock) => (
            request::RECEIVED_YESTERDAY,
            words.words(time::CLOCK, &clock),
        ),
        Received::On(day) => (request::RECEIVED_ON, words.words(time::DAY, &day)),
    };
    rsx! {
        span { class: "request-time", "{words.plain(label)} {when}" }
    }
}

/// A row of the list: the whole row is the submit button of a form of its own.
/// The account it stands for is held by the closure, never by the page. `first`,
/// the start of the first message, stands beside the button and is drawn over
/// the room the button keeps for it.
#[component]
fn Row(
    place: usize,
    line: RequestLine,
    first: Option<MessageText>,
    open: bool,
    today: Option<u64>,
) -> Element {
    let desk = use_context::<Desk>();
    let account = line.account;
    let marked = is_marked(&line);
    let state = if open { " open" } else { "" };
    let room = if first.is_some() { " with-text" } else { "" };
    rsx! {
        li { class: "request-item",
            form {
                id: request_form(place),
                class: "action-form",
                onsubmit: move |event: FormEvent| {
                    event.prevent_default();
                    desk.press(ShellControl::OpenRequest(account));
                },
                button { r#type: "submit", class: "request-row{state}{room}",
                    Mark { line: line.clone(), size: AvatarSize::Px40 }
                    span { class: "request-words",
                        SpokenAccount { number: line.number.clone() }
                        SenderName { name: line.name.clone() }
                        AccountLine { number: line.number }
                        if marked {
                            span { class: "name-sign", NotOfficialChip {} }
                        }
                    }
                    span { class: "request-meta",
                        RequestChip { trust: line.trust }
                        ReceivedLine { first_seen_ms: line.first_seen_ms, today }
                    }
                    Icon { name: IconName::Chevron, size: IconSize::Px16 }
                }
            }
            if let Some(first) = first {
                p { class: "request-first",
                    Untrusted { text: UserText::new(first.as_text().to_owned()) }
                }
            }
        }
    }
}
