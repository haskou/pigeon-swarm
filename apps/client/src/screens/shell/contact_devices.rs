// SPDX-License-Identifier: AGPL-3.0-only
//! The lines of a chat about the devices of its contact: a device was removed
//! from the account of the contact, or added to it, and "Got it" beside each.
//!
//! - A line is a block of plain text between the messages. It says what this
//!   device saw and when, and it names nobody: the head of the chat says who it
//!   is. It has no region, so nothing of it is read aloud when it comes or
//!   changes, because a contact can cause it.
//! - After a press the focus goes to a sentence, as a new element, or to the
//!   message box. No "Got it" button ever has `autofocus`: a key that was meant
//!   for something else would press it, and it ends the only sign of a change.
//! - A button that is not ready, one that is and one that is off are three
//!   elements, so a press that began on one is no press on the next. When one
//!   that has the focus is drawn anew, the page script gives the focus to the
//!   first sentence of its line, where no key ends a line.

use std::iter::once;
use std::rc::Rc;

use dioxus::prelude::*;
use pigeon_platform::utc_offset::LocalOffset;

use super::conversation::{Shown, offset_at};
use super::handlers::{ShellControl, device_line_form};
use super::{Desk, Locks, applier, perform};
use crate::components::action::ActionForm;
use crate::components::button::{Button, ButtonKind};
use crate::components::icon::{Icon, IconName, IconSize};
use crate::components::texts::texts;
use crate::model::first_run::notices::OverPage;
use crate::model::shell::contact_devices::{Buttons, Element as Sentence, Trouble};
use crate::model::shell::time::{clock, day_line};
use crate::model::shell::{ContactDevices, Conversation, DrawnLine, Outcome, Shell, ShellEvent};
use crate::port::chat::{ChatBackend, DeviceLineKind};
use crate::port::first_run::NodeBackend;
use crate::screens::notices::OverThisPage;
use crate::shell_driver;
use crate::text::arguments::{Clock, Counted, Day};
use crate::text::shell::contact_devices as text;
use crate::text::shell::time as time_keys;
use crate::text::{Key, NoArgs};

/// One line as the view draws it.
#[derive(Debug, Clone, PartialEq)]
pub struct LineView {
    /// The line.
    drawn: DrawnLine,
    /// The first sentence takes the focus.
    focus: bool,
    /// The local day and clock at which this device saw the change, when it
    /// knows.
    seen: Option<(Day, Clock)>,
    /// What went wrong with its ending.
    trouble: Option<TroubleView>,
    /// How its button is drawn.
    buttons: Buttons,
}

/// A sentence about something that went wrong.
#[derive(Debug, Clone, Copy, PartialEq)]
struct TroubleView {
    said: Key<NoArgs>,
    sentence: Sentence,
    focus: bool,
}

/// The lines of a chat as the view draws them.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct DeviceViews {
    /// The lines, the older change first.
    lines: Vec<LineView>,
    /// The end of the chat says that the changes could not be read.
    unread: bool,
}

/// The lines of `chat`. The day and the clock of each are in the local time that
/// `offsets` gives for its instant.
#[must_use]
pub fn views_of(chat: &Conversation, offsets: &dyn LocalOffset) -> DeviceViews {
    let devices: &ContactDevices = chat.contact_devices();
    let trouble_of = |kind| {
        let (trouble, sentence) = devices.trouble()?;
        let said = match trouble {
            Trouble::NotSaved(of) if of == kind => text::CLOSE_FAILED,
            Trouble::UnreadAfter(of) if of == kind => text::UNREAD,
            Trouble::NotSaved(_) | Trouble::UnreadAfter(_) | Trouble::Unread => return None,
        };
        Some(TroubleView {
            said,
            sentence,
            focus: devices.focuses(sentence),
        })
    };
    let lines = devices.lines().iter().map(|drawn| LineView {
        drawn: *drawn,
        focus: devices.focuses(drawn.sentence),
        seen: drawn.line.seen_unix_s.map(|seen| {
            let seen_ms = seen.saturating_mul(1_000);
            let offset = offset_at(offsets, seen_ms);
            (day_line(seen_ms, offset), clock(seen_ms, offset))
        }),
        trouble: trouble_of(drawn.line.kind),
        buttons: devices.buttons(),
    });
    DeviceViews {
        lines: lines.collect(),
        unread: matches!(devices.trouble(), Some((Trouble::Unread, _))),
    }
}

/// What stands in the list of a chat, in the order of the page.
#[derive(Debug, Clone, PartialEq)]
pub enum Row<T> {
    /// A message.
    Message(T),
    /// A line about the devices.
    Line(LineView),
    /// The line that says that the changes could not be read.
    Unread,
}

/// The messages `shown` with the lines of `views` between them. `message` gives
/// the message of an entry.
#[must_use]
pub fn in_order<T>(shown: Vec<T>, views: DeviceViews, message: fn(&T) -> &Shown) -> Vec<Row<T>> {
    let mut lines: Vec<(usize, LineView)> = views
        .lines
        .into_iter()
        .map(|view| {
            let over = shown.iter().rposition(|one| {
                let one = message(one);
                view.drawn.is_under(one.key, one.stored.map(|(at, _)| at))
            });
            (over.map_or(0, |rank| rank + 1), view)
        })
        .collect();
    lines.sort_by_key(|(rank, _)| *rank);
    let mut lines = lines.into_iter().peekable();
    let mut rows = Vec::with_capacity(shown.len() + lines.len());
    for (rank, one) in shown.into_iter().enumerate() {
        while let Some((_, view)) = lines.next_if(|(at, _)| *at <= rank) {
            rows.push(Row::Line(view));
        }
        rows.push(Row::Message(one));
    }
    rows.extend(lines.map(|(_, view)| Row::Line(view)));
    if views.unread {
        rows.push(Row::Unread);
    }
    rows
}

/// The key of the element of a line: there is one of each kind. It never reaches
/// the page.
#[must_use]
pub const fn line_key(view: &LineView) -> &'static str {
    match view.drawn.line.kind {
        DeviceLineKind::Removed => "devices-removed",
        DeviceLineKind::Added => "devices-added",
    }
}

/// The key of the element of the line that says that the changes could not be
/// read.
pub const UNREAD_KEY: &str = "devices-unread";

/// The ids of the first sentence of a line and of the sentence about its
/// trouble: its button is described by both.
const fn ids(kind: DeviceLineKind) -> (&'static str, &'static str) {
    match kind {
        DeviceLineKind::Removed => ("devices-removed-said", "devices-removed-trouble"),
        DeviceLineKind::Added => ("devices-added-said", "devices-added-trouble"),
    }
}

/// One line and its button.
#[component]
pub fn DeviceNote(view: LineView) -> Element {
    let words = texts();
    let kind = view.drawn.line.kind;
    let counted = Counted {
        count: u64::from(view.drawn.line.count),
    };
    let (first, after, seen) = match kind {
        DeviceLineKind::Removed => (text::REMOVED, Some(text::REMOVED_TEXT), text::REMOVED_SEEN),
        DeviceLineKind::Added => (text::ADDED, None, text::ADDED_SEEN),
    };
    let (said_id, trouble_id) = ids(kind);
    let described = match view.trouble {
        Some(_) => format!("{said_id} {trouble_id}"),
        None => said_id.to_owned(),
    };
    rsx! {
        div { class: "chat-device",
            div { class: "chat-device-block",
                Icon { name: IconName::Device, size: IconSize::Px16 }
                div { class: "chat-device-words",
                    for sentence in once(view.drawn.sentence) {
                        p {
                            key: "{sentence.number()}",
                            id: said_id,
                            class: "chat-device-title",
                            tabindex: "-1",
                            autofocus: view.focus,
                            "{words.words(first, &counted)}"
                        }
                    }
                    if let Some(after) = after {
                        p { class: "chat-device-text", "{words.words(after, &counted)}" }
                    }
                    if let Some((day, clock)) = view.seen {
                        p { class: "chat-device-text",
                            "{words.words(seen, &counted)} {words.words(time_keys::DAY, &day)}, {words.words(time_keys::CLOCK, &clock)}"
                        }
                    }
                    for trouble in view.trouble {
                        p {
                            key: "{trouble.sentence.number()}",
                            id: trouble_id,
                            class: "chat-device-trouble",
                            tabindex: trouble.sentence.is_for_the_focus().then_some("-1"),
                            autofocus: trouble.focus,
                            "aria-describedby": said_id,
                            "{words.plain(trouble.said)}"
                        }
                    }
                }
                GotIt { line: view.drawn, buttons: view.buttons, described }
            }
        }
    }
}

/// "Got it" beside `line`, described by the sentences with the ids `described`.
/// One that is not ready keeps its size and place and is no button of any form.
#[component]
fn GotIt(line: DrawnLine, buttons: Buttons, described: String) -> Element {
    let desk = use_context::<Desk>();
    let label = texts().plain(text::CLOSE);
    let form = device_line_form(line.line.kind);
    let key = match buttons {
        Buttons::NotReady => "not-ready",
        Buttons::Ready => "ready",
        Buttons::Off => "off",
    };
    rsx! {
        for key in once(key) {
            Button {
                key: "{key}",
                kind: ButtonKind::Neutral,
                label: label.clone(),
                form,
                small: true,
                described: described.clone(),
                waiting: buttons == Buttons::NotReady,
                busy: buttons == Buttons::Off,
                focus_after: ids(line.line.kind).0.to_owned(),
            }
        }
        if buttons == Buttons::Ready {
            ActionForm {
                id: form,
                onsubmit: move |_| desk.press(ShellControl::DeviceLineSeen(line.line.id)),
            }
        }
    }
}

/// The line that says that the changes could not be read, at the end of the
/// chat. It has no button: the next wake and the next opening read them again.
#[component]
pub fn DevicesUnread() -> Element {
    rsx! {
        div { class: "chat-device",
            div { class: "chat-device-block alone",
                Icon { name: IconName::Device, size: IconSize::Px16 }
                div { class: "chat-device-words",
                    p { class: "chat-device-text", "{texts().plain(text::UNREAD)}" }
                }
            }
        }
    }
}

/// Tells the model what the notices about the own devices draw over the shell and
/// above it. It is told while the page is drawn, so the draw that shows a bar, or
/// takes a notice away, already has no "Got it" that can be pressed.
pub(super) fn use_over_page(
    shell: Signal<Shell>,
    locks: Locks,
    backend: &Rc<dyn ChatBackend>,
    nodes: &Rc<dyn NodeBackend>,
) {
    let drawn = try_use_context::<OverThisPage>().map(|page| *page.0.read());
    let is_new = |drawn: &OverPage| {
        let shell = shell.peek();
        !shell.is_locking() && shell.over_page != *drawn
    };
    let Some(drawn) = drawn.filter(is_new) else {
        return;
    };
    if let Outcome::Moved(effect) = applier(shell, locks)(ShellEvent::OverPage(drawn)) {
        perform(shell, locks, backend, nodes, effect);
    }
}

/// Ends each wait of the lines of the open chat in its time. A wait that is not
/// the last one any more is refused by the model.
pub(super) fn use_settling(
    shell: Signal<Shell>,
    locks: Locks,
    backend: &Rc<dyn ChatBackend>,
    nodes: &Rc<dyn NodeBackend>,
) {
    let wait = use_memo(move || shell.read().devices_wait());
    let (backend, nodes) = (Rc::clone(backend), Rc::clone(nodes));
    use_effect(move || {
        if let Some(op) = wait() {
            spawn(shell_driver::end_the_settling(
                applier(shell, locks),
                Rc::clone(&backend),
                Rc::clone(&nodes),
                op,
            ));
        }
    });
}
