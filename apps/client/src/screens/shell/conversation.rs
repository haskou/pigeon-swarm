// SPDX-License-Identifier: AGPL-3.0-only
//! One conversation in the main pane ("Chat / conversation, text only",
//! "Chat / keys changed"): the head, the messages oldest first with a line
//! over the first message of each day, the line under the own messages, and the
//! composer.
//!
//! - A message is text the client did not write: drawn by
//!   [`MessageBody`], one isolated paragraph per line, and a link in it is
//!   text that goes nowhere.
//! - No sentence holds a name. The head, the first card and the line over a
//!   message show it as an element of its own, isolated; the field of the
//!   composer is described by the one in the head.
//! - The composer form is drawn anew only when the model bumps its
//!   generation or the contact changes, so a message that arrives never wipes
//!   half-typed text and text typed for one contact is never in the field of
//!   another. Its submit names the contact it was drawn for. It takes the next
//!   message while a send runs.
//! - An own message shows after the history, marked as sending, once its text is
//!   stored on this device; until then the text stays in the field. A refused one
//!   stays there with why, "Try again" and "Delete message", and one of an
//!   earlier run that was not sent stands there in the same way.
//! - A message the client cannot draw at once is cut, with the box of the
//!   client under it ([`MessageBody`]).
//! - The messages stand in a box that starts at its end ([`ChatStream`]), with
//!   the one status region of the page beside it, unless a dialog over the chat
//!   has it. No name and no message is ever in that region.
//! - Each avatar is filled with the colour of its account, and the name over
//!   a message is written in the lighter shade of the colour of who wrote it,
//!   the own account included. Decoration only: the name and the
//!   safety number say who it is.

use std::time::{Duration, SystemTime};

use dioxus::prelude::*;
use pigeon_platform::utc_offset::{LocalOffset, UtcOffset};

use super::contact_devices::{
    DeviceNote, DeviceViews, DevicesUnread, Row, UNREAD_KEY, in_order, line_key,
};
use super::delivery::{DeliveryLine, NotKnownAbove, PendingLine};
use super::handlers::{FieldForm, ShellControl, more_form};
use super::history::{FullNotice, UnsavedNotice};
use super::news::{NewLine, WayBack};
use super::parts::{MarkLine, NotOfficialChip, SpokenMark, TrustChip};
use super::requests::DoneLine;
use super::stream::ChatStream;
use super::{Desk, Fixed};
use crate::components::avatar::{Avatar, AvatarSize, initial_of};
use crate::components::button::{Button, ButtonKind};
use crate::components::end_mark::{EmptyMark, EndMark};
use crate::components::hold::{Added, AddedSize};
use crate::components::icon::{Icon, IconName, IconSize};
use crate::components::note::{Note, NoteKind, NoteLine, NoticeBox};
use crate::components::texts::texts;
use crate::components::untrusted::{MessageBody, Untrusted, classes};
use crate::components::user_colour::UserColour;
use crate::model::shell::official::is_marked;
use crate::model::shell::strings::chat::{HELD_NOTE, history_fault, readers_of, store_fault};
use crate::model::shell::strings::trust::{HOLD_BAR, KEYS_CHANGED_CANNOT_WAIT, keys_changed};
use crate::model::shell::strings::unreadable;
use crate::model::shell::time::{clock, day_line, day_number};
use crate::model::shell::{
    Beside, Composer, ComposerPhase, Conversation, Drawn, EndPlace, FreshWords, Full, Gate, Growth,
    LeftUnsent, LocalLine, Mark, MessageKey, PausedPlace, Pending, SendTicket, ShortNumber,
};
use crate::port::chat::{
    AccountKey, AddedBy, ContactLine, Direction, HistoryPosition, MessageText, RowKey, SendFault,
    Trust,
};
use crate::text::arguments::Counted;
use crate::text::history::erase;
use crate::text::shell::chat as text;
use crate::text::shell::name as name_text;
use crate::text::shell::time as time_keys;
use crate::text::{Key, NoArgs, UserText};

/// The id of the name in the head of a chat.
const CHAT_NAME_ID: &str = "chat-name";

/// What takes the keyboard of one opening of a chat when a control that had the
/// focus leaves the page: its message box, or what stands in its place. An id
/// holds the number of the opening and never the contact, so what leaves one chat
/// names nothing in another.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MessageBox(u64);

impl MessageBox {
    /// The one of `chat`.
    #[must_use]
    pub const fn of(chat: &Conversation) -> Self {
        Self(chat.opening)
    }

    /// The id of the element.
    #[must_use]
    pub fn id(self) -> String {
        format!("message-box-{}", self.0)
    }
}

/// The element that has the id of a [`MessageBox`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum KeysGoTo {
    /// The message field: it is empty, so a key replaces nothing and Enter sends
    /// nothing.
    Field,
    /// The element around the form, where Enter does nothing: the field holds a
    /// text, or can hold one.
    AroundTheForm,
    /// What stands there while there is no form.
    InItsPlace,
}

impl KeysGoTo {
    /// The one of `chat` with `composer`, which takes a message as `gate` says.
    fn of(chat: &Conversation, composer: &Composer, gate: Gate) -> Self {
        match gate {
            Gate::Paused | Gate::Off => Self::InItsPlace,
            Gate::Open
                if composer.refill.is_none()
                    && chat.field.is_filled(composer.form) != Some(true) =>
            {
                Self::Field
            }
            Gate::Open => Self::AroundTheForm,
        }
    }
}

/// One message as the view draws it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Shown {
    /// Which message it is, while the page changes around it.
    pub key: MessageKey,
    /// How many pieces of its text are drawn.
    pub pieces: usize,
    /// The last press on "Show more of it" drew the last of them.
    pub completed: bool,
    /// What was added of it while the view is held.
    pub growth: Growth,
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
    /// The line over the first new message stands over it, and says this.
    pub fresh: Option<FreshWords>,
    /// The text. `Debug` prints its length only.
    pub text: MessageText,
    /// What is said of it, for an own message.
    pub mark: Option<Mark>,
    /// For an own message that is not in the history: where its send is.
    pub pending: Option<PendingMark>,
    /// For an own message that was not sent and can be deleted: its deletion.
    pub delete: Option<UnsentDelete>,
    /// It offers no "Try again" of its own now.
    pub retrying: bool,
    /// Its place among the paused messages of the chat.
    pub paused: PausedPlace,
    /// What else is said under it, for its place in the chat.
    pub beside: Beside,
}

/// Where the send of a pending own message is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PendingMark {
    /// It runs.
    Sending,
    /// It was refused, for this reason; its ticket sends it again.
    Failed(SendFault, SendTicket),
    /// None runs: the message is of an earlier run and was not sent. It has this
    /// place among them, and this key sends it.
    Left(u64, RowKey),
}

/// The deletion of a message that was not sent.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct UnsentDelete {
    /// The message.
    pub row: RowKey,
    /// The last one did not work: the message is still there.
    pub failed: bool,
}

/// The conversation `chat` with the contact `row`. `me` is the own name and
/// `own` the own colour, once the own account is known; `shown` are its
/// messages, oldest first, each with its delivery line, and `devices` the lines
/// about the devices of the contact between them; `composer` is the
/// composer the shell keeps for the contact; `added_by` says how the contact
/// was added; `awaiting` says that no message of the contact is on this device
/// yet; `app_retries` says that the app sends the messages that wait again by
/// itself; `unsaved` is what was full when a message of the contact was not
/// stored; `emptied` says that the history of the chat was just deleted from
/// this device; `several_devices` says that the account has two or more active
/// devices: the messages of the others are not shown here; `unread` is the
/// number of new messages to draw for the chat; `speaks` says that the status
/// region of the page is the one of the chat; `gate` says whether the chat
/// takes a message; `mark` stands under the name in the head; `shared` says that
/// another contact has a name like this one.
#[component]
pub fn ConversationView(
    chat: Conversation,
    row: ContactLine,
    gate: Gate,
    me: UserText,
    #[props(default)] own: Option<UserColour>,
    shown: Vec<Shown>,
    #[props(default)] devices: DeviceViews,
    composer: Composer,
    #[props(default)] unsaved: Option<Full>,
    #[props(default)] emptied: bool,
    added_by: AddedBy,
    awaiting: bool,
    app_retries: bool,
    #[props(default)] several_devices: bool,
    #[props(default)] unread: u64,
    speaks: bool,
    mark: Option<ShortNumber>,
    shared: bool,
) -> Element {
    let name = UserText::new(row.name.text().to_owned());
    let words = texts();
    let colour = UserColour::of(row.account.bytes());
    let retry = gate == Gate::Open;
    let readers = readers_of(added_by).filter(|_| !chat.keys_marked(row.trust));
    let unreadable_count = chat.unsent.unreadable;
    let empty = shown.is_empty() && unreadable_count == 0 && chat.is_known();
    let cannot_wait = shown.iter().any(|one| {
        matches!(
            one.pending,
            Some(PendingMark::Failed(SendFault::KeysChanged, _))
        )
    });
    let older = chat.older();
    let desk = use_context::<Desk>();
    let onmore = use_callback(move |message| desk.press(ShellControl::MoreText(message)));
    rsx! {
        section { class: "conversation",
            ChatHead { row: row.clone(), mark,
                button {
                    r#type: "submit",
                    class: "icon-button",
                    form: ShellControl::ChatDetails.form(),
                    "aria-label": words.plain(text::CHAT_DETAILS),
                    Icon { name: IconName::Panel, size: IconSize::Px24 }
                }
                Fixed { control: ShellControl::ChatDetails }
            }
            ChatStream { chat: chat.clone(), speaks,
                if chat.is_reading() {
                    p { class: "chat-older", "{words.plain(text::LOADING)}" }
                } else if chat.loading_older {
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
                    IntroCard { name: name.clone(), colour, awaiting, readers }
                    if emptied {
                        p { class: "chat-empty", "{words.plain(erase::EMPTY)}" }
                    }
                }
                Messages {
                    shown,
                    devices,
                    me,
                    own,
                    name,
                    colour,
                    retry,
                    app_retries,
                    message_box: MessageBox::of(&chat),
                    onmore,
                }
                UnreadableUnsent { count: unreadable_count }
                for place in chat.end_place() {
                    EndOfChat { key: "{place.at.value()}-{place.press}-{place.release}", place }
                }
            }
            if chat.offers_the_end() {
                WayBack { unread }
            }
            if several_devices {
                p { class: "chat-empty", role: "note", "{words.plain(text::OTHER_DEVICES)}" }
            }
            if let Some(kind) = unsaved {
                div { class: "composer-area",
                    UnsavedNotice { kind }
                }
            }
            ComposerArea { chat, composer, row, gate, awaiting, shared, emptied: emptied && empty, cannot_wait }
        }
    }
}

/// The line that says how many messages of the chat were not sent and cannot be
/// read on this device; none when there is none.
#[component]
pub fn UnreadableUnsent(count: usize) -> Element {
    rsx! {
        if count > 0 {
            p { class: "chat-empty", role: "note", "{texts().words(text::UNSENT_UNREADABLE, &unreadable(count))}" }
        }
    }
}

/// The end mark after the messages, drawn with `place`. A new newest message, a
/// press on "Show more of it" and the drawing of messages that waited each have
/// a new mark, so what the page says of a mark is about what it was drawn with.
#[component]
fn EndOfChat(place: EndPlace) -> Element {
    let desk = use_context::<Desk>();
    rsx! {
        EndMark { onseen: move |in_view| desk.end_seen(place, in_view) }
    }
}

/// The head of a conversation: the contact of `row`, the trust in its keys, which
/// "Not verified" says too, and `children`, the controls of the screen. `mark`
/// stands under the name, and is said before it, also as the description of the
/// message box.
#[component]
pub fn ChatHead(row: ContactLine, mark: Option<ShortNumber>, children: Element) -> Element {
    let name = UserText::new(row.name.text().to_owned());
    let colour = UserColour::of(row.account.bytes());
    rsx! {
        header { class: "chat-head",
            Avatar { initial: initial_of(&name), size: AvatarSize::Px40, colour }
            if let Some(mark) = mark {
                div { class: "chat-who",
                    h2 { id: CHAT_NAME_ID, class: "chat-name",
                        SpokenMark { mark: mark.clone() }
                        Untrusted { text: name }
                    }
                    MarkLine { mark }
                }
            } else {
                h2 { id: CHAT_NAME_ID, class: "chat-name",
                    Untrusted { text: name }
                }
            }
            TrustChip { trust: row.trust }
            if is_marked(Some(row.trust), &row.name) {
                NotOfficialChip {}
            }
            {children}
        }
    }
}

/// The messages `shown`, oldest first, between the person `me` of the colour
/// `own` and the contact `name` of the colour `colour`, with the lines `devices`
/// about the devices of the contact between them. `retry` says whether an
/// own message that failed may offer "Try again", `app_retries` whether the app
/// sends the ones that wait again by itself, and `sends` whether this device
/// can ever send one again; `message_box` is the one of the chat, if it has
/// one. `onmore` takes the press on "Show more of it".
#[component]
pub fn Messages(
    shown: Vec<Shown>,
    #[props(default)] devices: DeviceViews,
    me: UserText,
    #[props(default)] own: Option<UserColour>,
    name: UserText,
    colour: UserColour,
    retry: bool,
    app_retries: bool,
    #[props(default = true)] sends: bool,
    #[props(default)] message_box: Option<MessageBox>,
    onmore: Callback<MessageKey>,
) -> Element {
    let words = texts();
    let places: Vec<Option<RunPlace>> = (0..shown.len())
        .map(|rank| run_place(&shown, rank))
        .collect();
    let entries: Vec<(Shown, Option<RunPlace>)> = shown.into_iter().zip(places).collect();
    let rows = in_order(entries, devices, |(one, _)| one);
    let rows = rows.into_iter().map(|row| match row {
        Row::Message((one, place)) => rsx! {
            Message {
                key: "{message_key(one.key)}",
                day: one
                    .time_ms
                    .filter(|_| one.first_of_day)
                    .map(|time_ms| words.words(time_keys::DAY, &day_line(time_ms, one.offset))),
                writer: if one.direction == Direction::Sent { me.clone() } else { name.clone() },
                colour: if one.direction == Direction::Sent { own } else { Some(colour) },
                one,
                place,
                retry,
                app_retries,
                sends,
                message_box,
                onmore,
            }
        },
        Row::Line(view) => rsx! {
            DeviceNote { key: "{line_key(&view)}", view }
        },
        Row::Unread => rsx! {
            DevicesUnread { key: "{UNREAD_KEY}" }
        },
    });
    rsx! {
        {rows}
    }
}

/// The place of a message in a run of new ones, while the view is held.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct RunPlace {
    run: Added,
    first: bool,
    last: bool,
}

/// The place of the message at `rank` of `shown` in its run; `None` when it is
/// not new.
fn run_place(shown: &[Shown], rank: usize) -> Option<RunPlace> {
    let run_at = |rank: usize| {
        let one = shown.get(rank)?;
        (one.growth == Growth::Whole).then_some(match one.stored {
            Some(_) => Added::Stored,
            None => Added::Session,
        })
    };
    let run = run_at(rank)?;
    Some(RunPlace {
        run,
        first: rank.checked_sub(1).and_then(run_at) != Some(run),
        last: run_at(rank + 1) != Some(run),
    })
}

/// The key of the element of the message `key`: a page of older messages, or a
/// message that arrives, leaves the element of every other one in place. It
/// never reaches the page.
fn message_key(key: MessageKey) -> String {
    match key {
        MessageKey::Stored(row) => format!("stored-{:?}", row.bytes()),
        MessageKey::Session(number) => format!("session-{number}"),
        MessageKey::Pending(ticket) => format!("pending-{}", ticket.value()),
        MessageKey::Unsent(row) => format!("unsent-{:?}", row.bytes()),
        MessageKey::Request(place) => format!("request-{place}"),
    }
}

/// The card over an empty conversation: who it is with, and who can read it.
/// The line of `readers` follows from how the contact was added; there is none
/// when that is not known or the keys are marked as changed. While no message of
/// the contact is on this device, a last line says to say hello.
#[component]
fn IntroCard(
    name: UserText,
    colour: UserColour,
    awaiting: bool,
    readers: Option<Key<NoArgs>>,
) -> Element {
    let words = texts();
    rsx! {
        div { class: "chat-start",
            div { class: "intro-card",
                div { class: "intro-top",
                    Avatar { initial: initial_of(&name), size: AvatarSize::Px84, colour }
                }
                div { class: "intro-words",
                    h3 { class: "intro-name",
                        Untrusted { text: name }
                    }
                    if let Some(readers) = readers {
                        p { class: "intro-private",
                            Icon { name: IconName::Lock, size: IconSize::Px14 }
                            span { "{words.plain(readers)}" }
                        }
                    }
                    if awaiting {
                        p { class: "intro-empty", "{words.plain(text::HELD_EMPTY)}" }
                    }
                }
            }
        }
    }
}

/// The messages of a chat as the view draws them: `stored`, the messages of
/// the history, oldest first, then `local`, the messages of the contact this
/// session could not store, then `unsent`, the own messages of an earlier run that
/// were not sent, then `pending`, the own messages sent from this window and not
/// stored yet, both in the order they were sent. A message that was not sent has
/// no time: the one of its press is older than messages over it. The clock and the
/// day of each stored message are in the local time that `offsets` gives for
/// its instant. `chat` says how much of each is drawn, and what was added while
/// the view is held.
pub fn shown_of(
    stored: &[Drawn<'_>],
    offsets: &dyn LocalOffset,
    local: &[LocalLine],
    unsent: &LeftUnsent<'_>,
    pending: &[Pending],
    chat: &Conversation,
) -> Vec<Shown> {
    let cuts = &chat.cuts;
    let unplaced = pending.iter().any(Pending::is_unplaced);
    let growth = |key, at| {
        chat.hold()
            .map_or(Growth::None, |hold| hold.growth(key, at))
    };
    let fresh = chat.fresh_line();
    let mut previous_day = None;
    let mut shown: Vec<Shown> = stored
        .iter()
        .map(|drawn| {
            let line = drawn.line;
            let offset = offset_at(offsets, line.time_ms);
            let day = day_number(line.time_ms, offset);
            let first_of_day = previous_day != Some(day);
            previous_day = Some(day);
            let key = MessageKey::Stored(line.row);
            Shown {
                key,
                pieces: cuts.pieces(key),
                completed: cuts.completed(key),
                growth: growth(key, Some(line.at)),
                stored: Some((line.at, line.row)),
                direction: line.direction,
                time_ms: Some(line.time_ms),
                offset,
                first_of_day,
                fresh: fresh
                    .filter(|fresh| fresh.over == line.at)
                    .map(|fresh| fresh.words),
                text: line.text.clone(),
                mark: drawn.mark,
                pending: None,
                delete: None,
                retrying: drawn.retrying,
                paused: drawn.paused,
                beside: drawn.beside,
            }
        })
        .collect();
    let of_message = |key| Shown {
        key,
        pieces: cuts.pieces(key),
        completed: cuts.completed(key),
        growth: growth(key, None),
        stored: None,
        direction: Direction::Received,
        time_ms: None,
        offset: UtcOffset::UTC,
        first_of_day: false,
        fresh: None,
        text: MessageText::new(String::new()),
        mark: None,
        pending: None,
        delete: None,
        retrying: false,
        paused: PausedPlace::Other,
        beside: Beside::Nothing,
    };
    shown.extend(local.iter().map(|local| Shown {
        text: local.text.clone(),
        ..of_message(MessageKey::Session(local.number))
    }));
    let delete = |row| UnsentDelete {
        row,
        failed: unsent.not_deleted.contains(&row),
    };
    shown.extend((0..).zip(&unsent.texts).map(|(place, one)| Shown {
        direction: Direction::Sent,
        text: one.text.clone(),
        pending: Some(PendingMark::Left(place, one.row)),
        delete: Some(delete(one.row)),
        retrying: unplaced,
        ..of_message(MessageKey::Unsent(one.row))
    }));
    shown.extend(pending.iter().map(|row| {
        Shown {
            direction: Direction::Sent,
            text: row.text.clone(),
            delete: row
                .unsent()
                .filter(|_| row.failed.is_some_and(SendFault::nothing_went_out))
                .map(delete),
            pending: Some(match row.failed {
                Some(fault) => PendingMark::Failed(fault, row.ticket),
                None => PendingMark::Sending,
            }),
            retrying: unplaced,
            ..of_message(MessageKey::Pending(row.ticket))
        }
    }));
    shown
}

/// The local UTC offset of `offsets` at the instant `time_ms` milliseconds
/// after 1 January 1970 UTC.
pub(in crate::screens) fn offset_at(offsets: &dyn LocalOffset, time_ms: u64) -> UtcOffset {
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

/// One message, written by `writer` whose colour is `colour`. `place` is its
/// place in a run of new ones: the run starts with its day line, if it has one.
#[component]
fn Message(
    one: Shown,
    place: Option<RunPlace>,
    day: Option<crate::text::Message>,
    writer: UserText,
    colour: Option<UserColour>,
    retry: bool,
    app_retries: bool,
    sends: bool,
    message_box: Option<MessageBox>,
    onmore: Callback<MessageKey>,
) -> Element {
    let own = one.direction == Direction::Sent;
    let class = if own { "message own" } else { "message" };
    let from = place
        .filter(|place| place.first)
        .map(|place| place.run.from());
    let to = place.filter(|place| place.last).map(|place| place.run.to());
    let over = day.is_some();
    let class = classes([Some(class), from.filter(|_| !over), to]);
    let before = match one.growth {
        Growth::Pieces { before } => Some(before),
        Growth::None | Growth::Whole => None,
    };
    let again = one.stored.filter(|_| retry && !one.retrying);
    rsx! {
        if let Some(day) = day {
            div { class: classes([Some("chat-day"), from]),
                p { class: "chat-day-label", "{day}" }
            }
        }
        if let Some(fresh) = one.fresh {
            NewLine { fresh }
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
                MessageBody {
                    text: UserText::new(one.text.as_text().to_owned()),
                    pieces: one.pieces,
                    completed: one.completed,
                    before,
                    form: more_form(one.key, more_place(&one)),
                    onmore: move |()| onmore.call(one.key),
                }
                if one.stored.is_none() && one.pending.is_none() {
                    p { class: "message-note", "{texts().plain(text::NOT_SAVED)}" }
                }
                if let Some(Mark::Under(state)) = one.mark {
                    DeliveryLine { state, app_retries, newest_paused: one.paused == PausedPlace::Newest, beside: one.beside, retry: again, sends, message_box }
                }
                if let Some(mark) = one.pending {
                    PendingLine { mark, retry: retry && !one.retrying, delete: one.delete, sends, message_box }
                }
            }
        }
        if one.mark == Some(Mark::NotKnownAbove) {
            NotKnownAbove {}
        }
        for place in place.filter(|place| place.last) {
            AddedSize { added: place.run }
        }
    }
}

/// The place of `one` that the form of "Show more of it" is named by, when its key
/// must not be.
const fn more_place(one: &Shown) -> Option<u64> {
    match (one.stored, one.pending) {
        (Some((at, _)), _) => Some(at.value()),
        (None, Some(PendingMark::Left(place, _))) => Some(place),
        (None, _) => None,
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

/// The part under the messages: the composer, or why there is none. `shared` says
/// that another contact has a name like this one: a contact that is not verified
/// has a line about it over the composer. `cannot_wait` says that a message of the
/// chat says that a new one cannot wait here.
#[component]
fn ComposerArea(
    chat: Conversation,
    composer: Composer,
    row: ContactLine,
    gate: Gate,
    awaiting: bool,
    shared: bool,
    emptied: bool,
    cannot_wait: bool,
) -> Element {
    // After a press on the button over the end of the chat, and on the last "Got
    // it" of a chat, the focus goes to the message box, or to what stands in its
    // place.
    let focus = chat.takes_focus() || chat.contact_devices.focuses_the_message_box();
    let message_box = MessageBox::of(&chat);
    let keys = KeysGoTo::of(&chat, &composer, gate);
    match gate {
        Gate::Paused => rsx! {
            div { class: "composer-area",
                div { class: "hold-bar", role: "note",
                    Icon { name: IconName::Alert, size: IconSize::Px22 }
                    div {
                        class: "hold-words",
                        id: message_box.id(),
                        tabindex: "-1",
                        autofocus: focus,
                        p { class: "hold-title", "{texts().plain(HOLD_BAR.title)}" }
                        p { class: "hold-text", "{texts().plain(HOLD_BAR.text)}" }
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
                ComposerOff { message_box, focus }
            }
        },
        Gate::Open => rsx! {
            div { class: "composer-area",
                if shared && row.trust != Trust::Verified {
                    NoteLine { kind: NoteKind::Warn, text: texts().plain(name_text::CHAT_LINE) }
                }
                if awaiting {
                    NoticeBox { notice: HELD_NOTE }
                }
                if chat.keys_marked(row.trust) {
                    if cannot_wait {
                        NoticeBox { notice: KEYS_CHANGED_CANNOT_WAIT }
                    } else if let Some(notice) = keys_changed(Trust::KeysChangedNotVerified) {
                        NoticeBox { notice }
                    }
                    // A box of its own keeps the button at its size, at the left.
                    div {
                        Button {
                            kind: ButtonKind::Neutral,
                            label: texts().plain(text::COMPARE_NUMBER),
                            form: ShellControl::Compare.form(),
                            small: true,
                        }
                        Fixed { control: ShellControl::Compare }
                    }
                }
                match composer.phase {
                    ComposerPhase::TooLong(excess) => {
                        let words = texts();
                        let excess = Counted { count: excess.characters() };
                        rsx! {
                            Note {
                                kind: NoteKind::Warn,
                                title: words.plain(text::SEND_TOO_LONG_TITLE),
                                text: words.words(text::SEND_TOO_LONG_BY, &excess),
                            }
                        }
                    }
                    ComposerPhase::Full(kind) => rsx! {
                        FullNotice { kind, deletable: true }
                    },
                    ComposerPhase::NotStored(fault) => rsx! {
                        NoticeBox { notice: store_fault(fault) }
                    },
                    ComposerPhase::Ready | ComposerPhase::Storing(_) => rsx! {},
                }
                if emptied {
                    DoneLine { line: texts().plain(erase::DELETED) }
                }
                ComposerForm { with: chat.with, composer, message_box, keys, focus }
            }
        },
    }
}

/// A composer that takes nothing: no form, no listener, and the Send mark
/// drawn off, as a picture with no control in it. `focus` gives it the focus.
#[component]
fn ComposerOff(message_box: MessageBox, focus: bool) -> Element {
    let off = texts().plain(text::COMPOSER_OFF);
    rsx! {
        div {
            class: "composer off",
            id: message_box.id(),
            role: "group",
            "aria-label": off.clone(),
            tabindex: "-1",
            autofocus: focus,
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

/// The element id of the mark that says whether the message field is empty.
pub(super) const EMPTY_MARK: &str = "message-empty";

/// The composer of the conversation with `with`: one text field and Send, a
/// round button with the send icon. The form is keyed on the contact and its
/// generation, so a new one replaces it only when the contact changes or the
/// model says so, and its submit names the contact it was drawn for. It takes
/// the next message while a send runs, and holds the text, read only, while it is
/// being stored. Its field is described by the name in the
/// head of the chat. `keys` says which element has the id of `message_box`. The
/// form and what is in it name it, so a new form takes the keyboard from the one it
/// replaces. `focus` gives the focus to the field, and to the element around the
/// form while a text was put into it: an engine selects a text whole when its field
/// takes the focus, and the next key would replace it. The mark after the field
/// says when it stops being empty and when it is empty again, and never what is
/// typed.
#[component]
fn ComposerForm(
    with: AccountKey,
    composer: Composer,
    message_box: MessageBox,
    keys: KeysGoTo,
    focus: bool,
) -> Element {
    let desk = use_context::<Desk>();
    let words = texts();
    let placeholder = words.plain(text::PLACEHOLDER);
    let form = FieldForm::Message(with);
    let generation = composer.form;
    let id = |of| (keys == of).then(|| message_box.id());
    let put_in = composer.refill.is_some();
    rsx! {
        for key in std::iter::once(form_key(with, generation)) {
            div {
                key: "{key}",
                id: id(KeysGoTo::AroundTheForm),
                class: "composer-box",
                tabindex: "-1",
                autofocus: focus && put_in,
                "data-focus-after": message_box.id(),
                form {
                    id: form.form(),
                    class: "composer",
                    onsubmit: move |event: FormEvent| desk.submit(form, &event),
                    input {
                        id: id(KeysGoTo::Field),
                        class: "composer-input",
                        r#type: "text",
                        name: form.field(),
                        placeholder: placeholder.clone(),
                        "aria-label": placeholder.clone(),
                        "aria-describedby": CHAT_NAME_ID,
                        initial_value: composer.refill.as_ref().map(MessageText::as_text),
                        readonly: matches!(composer.phase, ComposerPhase::Storing(_)),
                        autocomplete: "off",
                        required: true,
                        autofocus: focus && !put_in,
                        "data-focus-after": message_box.id(),
                    }
                    EmptyMark {
                        id: EMPTY_MARK,
                        onempty: move |empty| desk.field_seen(with, generation, empty),
                    }
                    button {
                        r#type: "submit",
                        class: "send-button",
                        "aria-label": words.plain(text::SEND),
                        "data-focus-after": message_box.id(),
                        Icon { name: IconName::Send, size: IconSize::Px17 }
                    }
                }
            }
        }
    }
}
