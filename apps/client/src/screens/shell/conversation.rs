// SPDX-License-Identifier: AGPL-3.0-only
//! One conversation in the main pane ("Chat / conversation, text only",
//! "Chat / keys changed"): the head, the messages oldest first with a line
//! over the first message of each day, the line under the own messages, and the
//! composer.
//!
//! - A message is text the client did not write: drawn by
//!   [`MessageBody`], one isolated paragraph per line, and a link in it is
//!   text that goes nowhere.
//! - A name goes into a sentence only through [`LineView`], isolated; into
//!   the placeholder of the composer only through `Texts::attribute`.
//! - The composer form is drawn anew only when the model bumps its
//!   generation or the contact changes, so a message that arrives never wipes
//!   half-typed text and text typed for one contact is never in the field of
//!   another. Its submit names the contact it was drawn for. It takes the next
//!   message while a send runs.
//! - An own message shows at once on Enter, after the history, marked as
//!   sending; a refused one stays there with why, and "Try again".
//! - Nothing here announces itself: the page has no live region.
//! - Each avatar is filled with the colour of its account, and the name over
//!   a message is written in the lighter shade of the colour of who wrote it,
//!   the own account included. Decoration only: the name and the
//!   safety number say who it is.

use std::time::{Duration, SystemTime};

use dioxus::prelude::*;
use pigeon_platform::utc_offset::{LocalOffset, UtcOffset};

use super::delivery::{DeliveryLine, NotKnownAbove, PendingLine};
use super::handlers::{FieldForm, ShellControl};
use super::history::FullNotice;
use super::parts::{LineView, PersonNote, TrustChip};
use super::{Desk, Fixed};
use crate::components::avatar::{Avatar, AvatarSize, initial_of};
use crate::components::button::{Button, ButtonKind};
use crate::components::icon::{Icon, IconName, IconSize};
use crate::components::texts::texts;
use crate::components::untrusted::{MessageBody, Untrusted};
use crate::components::user_colour::UserColour;
use crate::model::shell::strings::Line;
use crate::model::shell::strings::chat::{HELD_NOTE, history_fault, send_fault};
use crate::model::shell::strings::trust::{HOLD_BAR, keys_changed};
use crate::model::shell::time::{clock, day_line, day_number};
use crate::model::shell::{
    Composer, ComposerPhase, Conversation, Drawn, Gate, LocalLine, Mark, Pending, SendTicket,
};
use crate::port::chat::{
    AccountKey, ContactLine, Direction, HistoryPosition, MessageText, RowKey, SendFault, Trust,
};
use crate::screens::first_run::NoticeBox;
use crate::text::history::erase;
use crate::text::shell::chat as text;
use crate::text::shell::time as time_keys;
use crate::text::{Named, UserText};

/// One message as the view draws it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Shown {
    /// Its place in the history and its key; `None` for a message that is not
    /// stored.
    pub stored: Option<(HistoryPosition, RowKey)>,
    /// Who wrote it.
    pub direction: Direction,
    /// When it was stored; `None` for a message this device could not store.
    pub time_ms: Option<u64>,
    /// The local UTC offset at `time_ms`, for its clock and its day line; UTC
    /// when there is no time.
    pub offset: UtcOffset,
    /// It is the first stored message of its day: the day line goes over it.
    pub first_of_day: bool,
    /// The text. `Debug` prints its length only.
    pub text: MessageText,
    /// What is said of it, for an own message.
    pub mark: Option<Mark>,
    /// For an own message sent from this window and not stored yet: where
    /// its send is.
    pub pending: Option<PendingMark>,
    /// It was sent again: it offers no "Try again" of its own.
    pub retrying: bool,
}

/// Where the send of a pending own message is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PendingMark {
    /// It runs.
    Sending,
    /// It was refused, for this reason; its ticket sends it again.
    Failed(SendFault, SendTicket),
}

/// The conversation `chat` with the contact `row`. `me` is the own name and
/// `own` the own colour, once the own account is known; `shown` are its
/// messages, oldest first, each with its delivery line; `composer` is the
/// composer the shell keeps for the contact; `awaiting` says that the contact
/// is held by username and has not written yet; `app_retries` says that the app
/// sends the messages that wait again by itself; `emptied` says that the
/// history of the chat was just deleted from this device; `several_devices`
/// says that the account has two or more active devices: the messages of the
/// others are not shown here.
#[component]
pub fn ConversationView(
    chat: Conversation,
    row: ContactLine,
    me: UserText,
    #[props(default)] own: Option<UserColour>,
    shown: Vec<Shown>,
    composer: Composer,
    #[props(default)] emptied: bool,
    awaiting: bool,
    app_retries: bool,
    #[props(default)] several_devices: bool,
) -> Element {
    let name = UserText::new(row.name.text().to_owned());
    let words = texts();
    let colour = UserColour::of(row.account.bytes());
    let gate = chat.gate(&row);
    let retry = gate == Gate::Open;
    let held = row.is_held();
    let empty = shown.is_empty() && !chat.loading_newest && chat.fault.is_none();
    let older = chat.older();
    rsx! {
        section { class: "conversation",
            ChatHead { row: row.clone(),
                button {
                    r#type: "submit",
                    class: "icon-button",
                    form: ShellControl::ChatDetails.form(),
                    "aria-label": words.plain(text::CHAT_DETAILS),
                    Icon { name: IconName::Panel, size: IconSize::Px24 }
                }
                Fixed { control: ShellControl::ChatDetails }
            }
            div { class: "chat-stream",
                if chat.loading_older {
                    p { class: "chat-older", "{words.plain(text::LOADING_OLDER)}" }
                } else if older.is_some() {
                    div { class: "chat-older",
                        Button {
                            kind: ButtonKind::Link,
                            label: words.plain(text::SHOW_OLDER),
                            form: ShellControl::Older.form(),
                        }
                        Fixed { control: ShellControl::Older }
                    }
                }
                if let Some(fault) = chat.fault {
                    NoticeBox { notice: history_fault(fault) }
                }
                if empty {
                    IntroCard { name: name.clone(), colour, held, awaiting }
                    if emptied {
                        p { class: "chat-empty", "{words.plain(erase::EMPTY)}" }
                    }
                }
                Messages { shown, me, own, name: name.clone(), colour, retry, app_retries }
            }
            if several_devices {
                p { class: "chat-empty", role: "note", "{words.plain(text::OTHER_DEVICES)}" }
            }
            ComposerArea { chat, composer, row, gate, name, awaiting, emptied: emptied && empty }
        }
    }
}

/// The head of a conversation: the contact of `row`, the mark of its trust when
/// it says something, and `children`, the controls of the screen.
#[component]
pub fn ChatHead(row: ContactLine, children: Element) -> Element {
    let name = UserText::new(row.name.text().to_owned());
    let colour = UserColour::of(row.account.bytes());
    let chip = row.is_held()
        || matches!(
            row.trust,
            Trust::Verified | Trust::KeysChangedVerified | Trust::KeysChangedNotVerified
        );
    rsx! {
        header { class: "chat-head",
            Avatar { initial: initial_of(&name), size: AvatarSize::Px40, colour }
            h2 { class: "chat-name",
                Untrusted { text: name }
            }
            if chip {
                TrustChip { trust: row.trust }
            }
            {children}
        }
    }
}

/// The messages `shown`, oldest first, between the person `me` of the colour
/// `own` and the contact `name` of the colour `colour`. `retry` says whether an
/// own message that failed may offer "Try again", `app_retries` whether the app
/// sends the ones that wait again by itself, and `sends` whether this device
/// can ever send one again.
#[component]
pub fn Messages(
    shown: Vec<Shown>,
    me: UserText,
    #[props(default)] own: Option<UserColour>,
    name: UserText,
    colour: UserColour,
    retry: bool,
    app_retries: bool,
    #[props(default = true)] sends: bool,
) -> Element {
    let words = texts();
    rsx! {
        for (place, one) in shown.into_iter().enumerate() {
            Message {
                key: "{place}",
                day: one
                    .time_ms
                    .filter(|_| one.first_of_day)
                    .map(|time_ms| words.words(time_keys::DAY, &day_line(time_ms, one.offset))),
                writer: if one.direction == Direction::Sent { me.clone() } else { name.clone() },
                colour: if one.direction == Direction::Sent { own } else { Some(colour) },
                name: name.clone(),
                one,
                retry,
                app_retries,
                sends,
            }
        }
    }
}

/// The card over an empty conversation: who it is with, and who can read it.
/// A contact held by username was not verified, so the card does not say that
/// only the two of them can read; while it has not written, a line under the
/// card says the first message goes as a request.
#[component]
fn IntroCard(name: UserText, colour: UserColour, held: bool, awaiting: bool) -> Element {
    let words = texts();
    rsx! {
        div { class: "chat-start",
            div { class: "intro-card",
                div { class: "intro-top",
                    Avatar { initial: initial_of(&name), size: AvatarSize::Px84, colour }
                }
                div { class: "intro-words",
                    h3 { class: "intro-name",
                        Untrusted { text: name.clone() }
                    }
                    p { class: "intro-private",
                        Icon { name: IconName::Lock, size: IconSize::Px14 }
                        if held {
                            span { "{words.plain(text::HELD_PRIVATE)}" }
                        } else {
                            span {
                                LineView { line: Line::Named(text::PRIVATE), name: name.clone() }
                            }
                        }
                    }
                    if awaiting {
                        p { class: "intro-empty",
                            LineView { line: Line::Named(text::HELD_EMPTY), name }
                        }
                    }
                }
            }
        }
    }
}

/// The messages of a chat as the view draws them: `stored`, the messages of
/// the history, oldest first, then `local`, the messages of the contact this
/// session could not store, then `pending`, the own messages sent from this
/// window and not answered yet, in the order they were sent. The clock and the
/// day of each stored message are in the local time that `offsets` gives for
/// its instant.
pub fn shown_of(
    stored: &[Drawn<'_>],
    offsets: &dyn LocalOffset,
    local: &[LocalLine],
    pending: &[Pending],
) -> Vec<Shown> {
    let mut previous_day = None;
    let mut shown: Vec<Shown> = stored
        .iter()
        .map(|drawn| {
            let line = drawn.line;
            let offset = offset_at(offsets, line.time_ms);
            let day = day_number(line.time_ms, offset);
            let first_of_day = previous_day != Some(day);
            previous_day = Some(day);
            Shown {
                stored: Some((line.at, line.row)),
                direction: line.direction,
                time_ms: Some(line.time_ms),
                offset,
                first_of_day,
                text: line.text.clone(),
                mark: drawn.mark,
                pending: None,
                retrying: drawn.retrying,
            }
        })
        .collect();
    shown.extend(local.iter().map(|local| Shown {
        stored: None,
        direction: Direction::Received,
        time_ms: None,
        offset: UtcOffset::UTC,
        first_of_day: false,
        text: local.text.clone(),
        mark: None,
        pending: None,
        retrying: false,
    }));
    shown.extend(pending.iter().map(|row| Shown {
        stored: None,
        direction: Direction::Sent,
        time_ms: None,
        offset: UtcOffset::UTC,
        first_of_day: false,
        text: row.text.clone(),
        mark: None,
        pending: Some(match row.failed {
            Some(fault) => PendingMark::Failed(fault, row.ticket),
            None => PendingMark::Sending,
        }),
        retrying: false,
    }));
    shown
}

/// The local UTC offset of `offsets` at the instant `time_ms` milliseconds
/// after 1 January 1970 UTC.
pub(super) fn offset_at(offsets: &dyn LocalOffset, time_ms: u64) -> UtcOffset {
    offset_after(offsets, SystemTime::UNIX_EPOCH, time_ms)
}

/// The local UTC offset of `offsets` at `time_ms` milliseconds after `origin`;
/// UTC when `SystemTime` cannot hold that instant (it is narrower than `u64`
/// milliseconds on some targets).
pub(super) fn offset_after(
    offsets: &dyn LocalOffset,
    origin: SystemTime,
    time_ms: u64,
) -> UtcOffset {
    origin
        .checked_add(Duration::from_millis(time_ms))
        .map_or(UtcOffset::UTC, |at| offsets.offset_at(at))
}

/// One message, written by `writer` whose colour is `colour`.
#[component]
fn Message(
    one: Shown,
    day: Option<crate::text::Message>,
    writer: UserText,
    colour: Option<UserColour>,
    name: UserText,
    retry: bool,
    app_retries: bool,
    sends: bool,
) -> Element {
    let own = one.direction == Direction::Sent;
    let class = if own { "message own" } else { "message" };
    let again = one.stored.filter(|_| retry && !one.retrying);
    rsx! {
        if let Some(day) = day {
            div { class: "chat-day",
                p { class: "chat-day-label", "{day}" }
            }
        }
        article { class,
            Avatar { initial: initial_of(&writer), size: AvatarSize::Px40, colour }
            div { class: "message-main",
                p { class: "message-head",
                    WriterName { writer, colour }
                    if let Some(time_ms) = one.time_ms {
                        span { class: "message-time", "{texts().words(time_keys::CLOCK, &clock(time_ms, one.offset))}" }
                    }
                }
                MessageBody { text: UserText::new(one.text.as_text().to_owned()) }
                if one.stored.is_none() && one.pending.is_none() {
                    p { class: "message-note", "{texts().plain(text::NOT_SAVED)}" }
                }
                if let Some(Mark::Under(state)) = one.mark {
                    DeliveryLine { state, app_retries, name, retry: again, sends }
                }
                if let Some(mark) = one.pending {
                    PendingLine { mark, retry }
                }
            }
        }
        if one.mark == Some(Mark::NotKnownAbove) {
            NotKnownAbove {}
        }
    }
}

/// The name over a message: in the lighter shade of `colour`, a named style
/// property, else in the colour of the style sheet.
#[component]
fn WriterName(writer: UserText, colour: Option<UserColour>) -> Element {
    match colour {
        Some(colour) => rsx! {
            span { class: "message-name", color: colour.name().css(),
                Untrusted { text: writer }
            }
        },
        None => rsx! {
            span { class: "message-name",
                Untrusted { text: writer }
            }
        },
    }
}

/// The part under the messages: the composer, or why there is none.
#[component]
fn ComposerArea(
    chat: Conversation,
    composer: Composer,
    row: ContactLine,
    gate: Gate,
    name: UserText,
    awaiting: bool,
    emptied: bool,
) -> Element {
    match gate {
        Gate::Paused => rsx! {
            div { class: "composer-area",
                div { class: "hold-bar", role: "note",
                    Icon { name: IconName::Alert, size: IconSize::Px22 }
                    div { class: "hold-words",
                        p { class: "hold-title",
                            LineView { line: HOLD_BAR.title, name: name.clone() }
                        }
                        p { class: "hold-text",
                            LineView { line: HOLD_BAR.text, name }
                        }
                    }
                    Button {
                        kind: ButtonKind::Primary,
                        label: texts().plain(text::COMPARE_NUMBER),
                        form: ShellControl::Compare.form(),
                        small: true,
                    }
                }
                Fixed { control: ShellControl::Compare }
            }
        },
        Gate::Off => rsx! {
            div { class: "composer-area",
                ComposerOff {}
            }
        },
        Gate::Open => rsx! {
            div { class: "composer-area",
                if awaiting {
                    PersonNote { notice: HELD_NOTE, name: name.clone() }
                }
                if row.trust == Trust::KeysChangedNotVerified || chat.warned {
                    if let Some(notice) = keys_changed(Trust::KeysChangedNotVerified) {
                        PersonNote { notice, name: name.clone() }
                    }
                }
                match composer.phase {
                    ComposerPhase::Refused(fault) => rsx! {
                        NoticeBox { notice: send_fault(fault) }
                    },
                    ComposerPhase::Full(kind) => rsx! {
                        FullNotice { kind }
                    },
                    ComposerPhase::Ready => rsx! {},
                }
                if emptied {
                    p { class: "chat-done", role: "note",
                        Icon { name: IconName::Check, size: IconSize::Px17 }
                        span { "{texts().plain(erase::DELETED)}" }
                    }
                }
                ComposerForm { with: chat.with, composer, name }
            }
        },
    }
}

/// A composer that takes nothing: no form, no listener, and the Send mark
/// drawn off, as a picture with no control in it.
#[component]
fn ComposerOff() -> Element {
    let off = texts().plain(text::COMPOSER_OFF);
    rsx! {
        div { class: "composer off",
            input {
                class: "composer-input",
                r#type: "text",
                disabled: true,
                placeholder: off.clone(),
                "aria-label": off,
            }
            span { class: "send-button", "aria-hidden": "true",
                Icon { name: IconName::Send, size: IconSize::Px17 }
            }
        }
    }
}

/// The key of the composer form of the contact `with` at `generation`. It
/// holds both, so the form of another contact is a new element even when its
/// generation is the same: text typed in one field is never in the field of
/// another contact. The key never reaches the page.
fn form_key(with: AccountKey, generation: u32) -> String {
    format!("{:?}-{generation}", with.bytes())
}

/// The composer of the conversation with `with`: one text field and Send, a
/// round button with the send icon. The form is keyed on the contact and its
/// generation, so a new one replaces it only when the contact changes or the
/// model says so, and its submit names the contact it was drawn for. It takes
/// the next message while a send runs.
#[component]
fn ComposerForm(with: AccountKey, composer: Composer, name: UserText) -> Element {
    let desk = use_context::<Desk>();
    let words = texts();
    let placeholder = words.attribute(text::PLACEHOLDER, &Named, &[name]);
    let form = FieldForm::Message(with);
    rsx! {
        for key in std::iter::once(form_key(with, composer.form)) {
            form {
                key: "{key}",
                id: form.form(),
                class: "composer",
                onsubmit: move |event: FormEvent| desk.submit(form, &event),
                input {
                    class: "composer-input",
                    r#type: "text",
                    name: form.field(),
                    placeholder: placeholder.clone(),
                    "aria-label": placeholder.clone(),
                    initial_value: composer.refill.as_ref().map(MessageText::as_text),
                    autocomplete: "off",
                    required: true,
                }
                button {
                    r#type: "submit",
                    class: "send-button",
                    "aria-label": words.plain(text::SEND),
                    Icon { name: IconName::Send, size: IconSize::Px17 }
                }
            }
        }
    }
}
