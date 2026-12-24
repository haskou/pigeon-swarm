// SPDX-License-Identifier: AGPL-3.0-only
//! The lines of the open chat about the devices of its contact: a device was
//! removed from the account of the contact, or added to it.
//!
//! - Only a press on "Got it" ends a line, with the number that was drawn. The
//!   account library ends the devices that this number counts and no other.
//! - Such a line can be the only sign of a removal, so a press that was meant
//!   for something else must not end it: a press counts only [`SETTLED_AFTER`]
//!   after the last thing that moved the buttons or changed a number, and never
//!   while a dialog, the settings or a notice about the own devices lie over
//!   the chat.
//! - The changes are listed when the chat opens, after each ending, each
//!   failure and each wake of the runtime, one list at a time. An ending uses up
//!   the numbers of the last list, so no button works until the next one came.
//!   No list runs by itself: a list that failed runs again with the next wake
//!   and the next opening.
//! - A list that a wake asked for waits while the page says that the end of the
//!   chat is out of view, as a message does ([`super::end`]): a block that is
//!   added there would move the text in view.
//! - The contact can cause a line. So none is spoken, and none takes the focus
//!   when it comes or changes. After a press the focus goes to a sentence that
//!   is a new element, or to the message box, and never to a button.

use std::cmp::Ordering;
use std::time::Duration;

use super::{
    ChangeState, Composer, Conversation, Drawn, Fresh, Full, LeftUnsent, Link, LocalLine,
    MessageKey, Op, Pending, Refusal, Shell, ShellEffect, ShortNumber, Step, Whose,
};
use crate::model::first_run::notices::{ANSWER_WAIT, OverPage};
use crate::port::chat::{
    ContactFacts, ContactLine, DeviceLine, DeviceLineId, DeviceLineKind, DeviceLinesFault,
    HistoryFault, HistoryPosition, NotEnded,
};

/// How long a press does nothing after the buttons moved or a number changed.
pub const SETTLED_AFTER: Duration = ANSWER_WAIT;

/// When the changes are listed again.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Due {
    /// Not before something asks for it.
    No,
    /// Once the end of the chat is not out of view.
    AtTheEnd,
    /// As soon as nothing else is asked for.
    Now,
}

/// The call that runs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Runs {
    /// None.
    Nothing,
    /// The list of this operation.
    List(Op),
    /// The ending of the line of this kind.
    Ending(Op, DeviceLineKind),
}

/// The messages a line stands after.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Place {
    /// The newest stored message.
    stored: Option<HistoryPosition>,
    /// The newest message of this session.
    session: Option<u64>,
}

/// The number of an element of the page: another number is a new element.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Element(u64);

impl Element {
    /// The number, for its key.
    #[must_use]
    pub const fn number(self) -> u64 {
        self.0
    }

    /// Whether it was made to take the focus.
    #[must_use]
    pub const fn is_for_the_focus(self) -> bool {
        self.0 > 0
    }
}

/// One line as it stands in the chat.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DrawnLine {
    /// What was listed.
    pub line: DeviceLine,
    /// The element of its first sentence. A new one can take the focus.
    pub sentence: Element,
    /// Where it stands; `None` while the messages are not known: at the end.
    place: Option<Place>,
}

/// What a line of the client says about the last list or the last ending.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Trouble {
    /// The ending of the line of this kind was not saved.
    NotSaved(DeviceLineKind),
    /// The changes could not be read right after the ending of the line of this
    /// kind was not saved: said at that line, in the place of that.
    UnreadAfter(DeviceLineKind),
    /// The changes could not be read: said at the end of the chat.
    Unread,
}

/// What takes the focus after a press.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Focus {
    /// This sentence.
    Sentence(Element),
    /// The message box, or what stands in its place.
    MessageBox,
}

/// How the buttons of the lines are drawn.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Buttons {
    /// The wait runs, or something lies over the chat: in their place, and no
    /// press does anything.
    NotReady,
    /// A press counts.
    Ready,
    /// No number is held, or an ending runs: off.
    Off,
}

/// The lines about the devices of the contact of one opened chat.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ContactDevices {
    /// The lines, at most one of each kind, the older change first.
    lines: Vec<DrawnLine>,
    /// What went wrong, and the element that says it.
    trouble: Option<(Trouble, Element)>,
    /// What takes the focus, until the next press.
    focus: Option<Focus>,
    /// The last element that was made to take the focus.
    last: Element,
    /// The list that is due or runs follows an ending that was not saved.
    after_failure: bool,
    due: Due,
    runs: Runs,
    /// The numbers of `lines` are those of the last list, and no ending used
    /// them.
    held: bool,
    /// The wait that runs.
    wait: Option<Op>,
    /// Something lies over the chat. The wait begins when it is gone.
    behind: bool,
}

impl Default for ContactDevices {
    fn default() -> Self {
        Self::new()
    }
}

impl ContactDevices {
    /// No line, and no list asked for.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            lines: Vec::new(),
            trouble: None,
            focus: None,
            last: Element(0),
            after_failure: false,
            due: Due::No,
            runs: Runs::Nothing,
            held: false,
            wait: None,
            behind: false,
        }
    }

    /// Those of a chat that opens: the changes are listed once its messages were
    /// read.
    pub(super) fn of_an_opening() -> Self {
        Self {
            due: Due::Now,
            ..Self::new()
        }
    }

    /// The lines, the older change first.
    #[must_use]
    pub fn lines(&self) -> &[DrawnLine] {
        &self.lines
    }

    /// What went wrong, and the element that says it.
    #[must_use]
    pub const fn trouble(&self) -> Option<(Trouble, Element)> {
        self.trouble
    }

    /// Whether `sentence` takes the focus.
    #[must_use]
    pub fn focuses(&self, sentence: Element) -> bool {
        self.focus == Some(Focus::Sentence(sentence))
    }

    /// Whether the message box, or what stands in its place, takes the focus.
    #[must_use]
    pub fn focuses_the_message_box(&self) -> bool {
        self.focus == Some(Focus::MessageBox)
    }

    /// How the buttons are drawn.
    #[must_use]
    pub const fn buttons(&self) -> Buttons {
        match (self.held, self.wait) {
            (false, _) => Buttons::Off,
            (true, None) if !self.behind => Buttons::Ready,
            (true, _) => Buttons::NotReady,
        }
    }

    /// A press of the person came: what the last one moved the focus to does not
    /// take it again.
    pub(super) const fn pressed(&mut self) {
        self.focus = None;
    }

    /// The messages were numbered anew: the lines stand at the end.
    pub(super) fn unplaced(&mut self) {
        for line in &mut self.lines {
            line.place = None;
        }
    }

    /// A new element, which takes the focus.
    const fn new_focus(&mut self) -> Element {
        self.last = Element(self.last.0.wrapping_add(1));
        self.focus = Some(Focus::Sentence(self.last));
        self.last
    }

    fn wakes(&mut self) {
        self.due = self.due.max(Due::AtTheEnd);
    }

    fn line_mut(&mut self, kind: DeviceLineKind) -> Option<&mut DrawnLine> {
        self.lines.iter_mut().find(|one| one.line.kind == kind)
    }

    /// Takes the list `listed`. A line that is drawn keeps its place.
    fn take(&mut self, listed: Vec<DeviceLine>) {
        let before = std::mem::take(&mut self.lines);
        self.lines = listed
            .into_iter()
            .map(|line| DrawnLine {
                line,
                ..before
                    .iter()
                    .find(|one| one.line.kind == line.kind)
                    .copied()
                    .unwrap_or(DrawnLine {
                        line,
                        sentence: Element::default(),
                        place: None,
                    })
            })
            .collect();
        // A change with no time keeps the order of the library.
        self.lines.sort_by(
            |one, other| match (one.line.seen_unix_s, other.line.seen_unix_s) {
                (Some(one), Some(other)) => one.cmp(&other),
                (None, _) | (_, None) => Ordering::Equal,
            },
        );
        self.held = true;
        let still_said = match self.trouble {
            Some((Trouble::NotSaved(kind), _)) => self.line_mut(kind).is_some(),
            Some((Trouble::UnreadAfter(_) | Trouble::Unread, _)) | None => false,
        };
        if !still_said {
            self.trouble = None;
        }
    }

    /// The changes could not be read: the lines stay, and no number is held. It
    /// is said in the place of the sentence that asks to try again. Only the
    /// list right after that failure is a part of the press, so only it moves
    /// the focus.
    fn not_read(&mut self, after_failure: bool) {
        self.held = false;
        match self.trouble {
            Some((Trouble::NotSaved(kind), _)) => {
                let element = if after_failure && self.focus.is_some() {
                    self.new_focus()
                } else {
                    Element::default()
                };
                self.trouble = Some((Trouble::UnreadAfter(kind), element));
            }
            Some((Trouble::UnreadAfter(_) | Trouble::Unread, _)) => {}
            None => self.trouble = Some((Trouble::Unread, Element::default())),
        }
    }

    /// The line of `kind` was ended: it goes, and the focus goes to the sentence
    /// of the line that is left, or to the message box.
    fn ended(&mut self, kind: DeviceLineKind) {
        self.lines.retain(|one| one.line.kind != kind);
        if self.lines.is_empty() {
            self.focus = Some(Focus::MessageBox);
            return;
        }
        let sentence = self.new_focus();
        if let Some(left) = self.lines.first_mut() {
            left.sentence = sentence;
        }
    }
}

/// What moves the buttons of the lines, or changes what they end. Two equal ones
/// are one view: a press on it counts once it stood for [`SETTLED_AFTER`].
#[derive(PartialEq, Eq)]
struct View<'a> {
    /// The opening of the chat.
    opening: u64,
    /// Each line: its kind, its number, its time and its place.
    lines: Vec<(DeviceLineKind, u32, Option<u64>, Option<Place>)>,
    trouble: Option<Trouble>,
    /// The numbers can be ended.
    held: bool,
    messages: Messages<'a>,
    around: Around<'a>,
}

/// What is drawn between the lines and over them.
#[derive(PartialEq, Eq)]
struct Messages<'a> {
    stored: Vec<Drawn<'a>>,
    session: &'a [LocalLine],
    pending: &'a [Pending],
    /// The ones of an earlier run that were not sent, with the deletions that
    /// failed, and how many more cannot be read.
    unsent: (LeftUnsent<'a>, usize),
    fresh: Option<&'a Fresh>,
    /// How often the list was drawn anew from its end, and how often more of a
    /// message was.
    presses: (u64, u64),
    /// What stands over them: a page is read, the newest or an older one.
    reading: (bool, bool),
    fault: Option<HistoryFault>,
}

/// What stands around the messages, or over them: the notices over the chat, its
/// head, the button over its end and what is drawn at the message box.
#[derive(PartialEq, Eq)]
struct Around<'a> {
    link: Link,
    password: &'a ChangeState,
    unnamed: (&'a [LocalLine], u64),
    contact: Option<&'a ContactLine>,
    facts: ContactFacts,
    /// The short number under the name, and that another name is like it.
    alike: (Option<ShortNumber>, bool),
    composer: Option<&'a Composer>,
    unsaved: Option<Full>,
    over_page: OverPage,
    /// The name in the banner about the own node.
    own_node: Option<&'a str>,
    /// That a send went to keys that changed, that the history was just deleted,
    /// that the account has several devices, that no message of the contact is
    /// here yet, that the own node has no such account, and the button over the end
    /// of the chat.
    notes: [bool; 6],
}

impl Conversation {
    /// Where a line that comes now stands: after every message that is drawn.
    /// `None` while the messages are not known.
    fn end_of_messages(&self, session: Option<u64>) -> Option<Place> {
        self.is_known().then(|| Place {
            stored: self.newest_drawn(),
            session,
        })
    }
}

impl DrawnLine {
    /// Whether it stands under the message `key`, which is at `at` when it is
    /// stored. An own message that is not in the history stands under every line
    /// that has a place.
    #[must_use]
    pub fn is_under(&self, key: MessageKey, at: Option<HistoryPosition>) -> bool {
        let Some(place) = self.place else {
            return true;
        };
        match key {
            MessageKey::Stored(_) => at.is_some() && at <= place.stored,
            MessageKey::Session(number) => Some(number) <= place.session,
            MessageKey::Pending(_) | MessageKey::Unsent(_) | MessageKey::Request(_) => false,
        }
    }
}

impl Shell {
    /// The wait of the lines of the open chat, which ends after
    /// [`SETTLED_AFTER`].
    #[must_use]
    pub fn devices_wait(&self) -> Option<Op> {
        self.chat().and_then(|chat| chat.contact_devices.wait)
    }

    /// Whether nothing lies over the open chat: no dialog, no settings page and
    /// no notice about the own devices.
    fn has_the_chat_in_front(&self) -> bool {
        self.uncovered() && !self.over_page.covered
    }

    /// The view of the lines of the open chat; `None` when there is none, or
    /// while something lies over it.
    fn view_of_devices(&self) -> Option<View<'_>> {
        let chat = self.chat().filter(|_| self.has_the_chat_in_front())?;
        let devices = &*chat.contact_devices;
        if devices.lines.is_empty() {
            return None;
        }
        let of = |one: &DrawnLine| {
            (
                one.line.kind,
                one.line.count,
                one.line.seen_unix_s,
                one.place,
            )
        };
        Some(View {
            opening: chat.opening,
            lines: devices.lines.iter().map(of).collect(),
            trouble: devices.trouble.map(|(trouble, _)| trouble),
            held: devices.held,
            messages: Messages {
                stored: self.drawn(chat),
                session: self.drawn_local(chat),
                pending: self.pending_of(chat.with),
                unsent: (self.left_unsent(chat), chat.unsent.unreadable),
                fresh: chat.news.fresh.as_ref(),
                presses: (chat.starts(), chat.cuts.presses()),
                reading: (chat.is_reading(), chat.loading_older),
                fault: chat.fault,
            },
            around: self.around(chat),
        })
    }

    fn around(&self, chat: &Conversation) -> Around<'_> {
        let contact = self.row(chat.with);
        let alike = contact.map_or((None, false), |row| {
            let warns = self.names.warns(Whose::Contact, row.account, &row.name);
            (self.names.mark(row), warns)
        });
        Around {
            link: self.link,
            password: &self.password.state,
            unnamed: (&self.unnamed, self.cuts.presses()),
            contact,
            facts: self.facts(chat.with),
            alike,
            composer: self.composers.get(&chat.with),
            unsaved: self.unsaved_notice(chat),
            over_page: self.over_page,
            own_node: self.own_node.banner(),
            notes: [
                chat.warned,
                self.deleted == Some(chat.with),
                self.active_devices.several(),
                self.awaits_answer(),
                self.node_lacks_account(),
                chat.offers_the_end(),
            ],
        }
    }

    /// This shell, just made from `before`, with each new line at its place, and
    /// with a new wait when the buttons moved or a number changed.
    pub(super) fn with_devices_settled(mut self, before: &Self) -> Self {
        let Some(chat) = self.chat() else {
            return self;
        };
        if chat.contact_devices.lines.is_empty() {
            if let Some(chat) = self.chat_mut() {
                chat.contact_devices.wait = None;
            }
            return self;
        }
        let end = chat.end_of_messages(self.drawn_local(chat).last().map(|line| line.number));
        if let Some(chat) = self.chat_mut() {
            for line in &mut chat.contact_devices.lines {
                line.place = line.place.or(end);
            }
        }
        let now = self.view_of_devices();
        if now.is_some() && now == before.view_of_devices() {
            return self;
        }
        let wait = now.is_some().then(|| self.take_op());
        if let Some(chat) = self.chat_mut() {
            chat.contact_devices.behind = wait.is_none();
            chat.contact_devices.wait = wait;
        }
        self
    }

    /// This shell and `effect`, or the list that is due when nothing else is
    /// asked for. One call about the lines runs at a time, and none before the
    /// messages of the chat were read.
    pub(super) fn with_due_devices(mut self, effect: ShellEffect) -> (Self, ShellEffect) {
        let runs_now = effect == ShellEffect::None
            && self.chat().is_some_and(|chat| {
                let devices = &*chat.contact_devices;
                let due = match devices.due {
                    Due::No => false,
                    Due::AtTheEnd => !chat.end_is_away(),
                    Due::Now => true,
                };
                due && devices.runs == Runs::Nothing && !chat.is_reading()
            });
        if !runs_now {
            return (self, effect);
        }
        let op = self.take_op();
        let Some(chat) = self.chat_mut() else {
            return (self, effect);
        };
        chat.contact_devices.due = Due::No;
        chat.contact_devices.runs = Runs::List(op);
        let with = chat.with;
        (self, ShellEffect::ListContactDevices { op, with })
    }
}

/// The runtime says that the devices of some contact changed: the ones of the
/// open chat are listed again.
pub(super) fn woken(shell: &Shell) -> Shell {
    let mut next = shell.clone();
    if let Some(chat) = next.chat_mut() {
        chat.contact_devices.wakes();
    }
    next
}

/// "Got it" on the line drawn with `line`: the one thing that ends it. Refused
/// for a number that is not the one drawn now, while a call about the lines
/// runs, before the wait is over and while something lies over the chat.
pub(super) fn got_it(shell: &Shell, line: DeviceLineId) -> Step {
    if !shell.has_the_chat_in_front() {
        return Err(Refusal::Unexpected);
    }
    let mut next = shell.clone();
    let op = next.take_op();
    let devices = &mut next.chat_mut().ok_or(Refusal::Unexpected)?.contact_devices;
    let drawn = devices.lines.iter().find(|one| one.line.id == line);
    let kind = drawn.ok_or(Refusal::Unexpected)?.line.kind;
    if devices.runs != Runs::Nothing {
        return Err(Refusal::Busy);
    }
    if devices.buttons() != Buttons::Ready {
        return Err(Refusal::Unexpected);
    }
    devices.runs = Runs::Ending(op, kind);
    devices.held = false;
    devices.trouble = None;
    Ok((next, ShellEffect::EndContactDevices { op, line }))
}

/// The answer of the list of the operation `op`. A closed account says nothing
/// here: the state of the link does.
pub(super) fn listed(
    shell: &Shell,
    op: Op,
    answer: Result<Vec<DeviceLine>, DeviceLinesFault>,
) -> Step {
    let mut next = shell.clone();
    let devices = next
        .chat_mut()
        .map(|chat| &mut chat.contact_devices)
        .filter(|devices| devices.runs == Runs::List(op))
        .ok_or(Refusal::Unexpected)?;
    devices.runs = Runs::Nothing;
    let after_failure = std::mem::take(&mut devices.after_failure);
    match answer {
        Ok(lines) => devices.take(lines),
        Err(DeviceLinesFault::NotRead) => devices.not_read(after_failure),
        Err(DeviceLinesFault::Closed) => devices.held = false,
    }
    Ok((next, ShellEffect::None))
}

/// The answer of the ending of the operation `op`. Whatever it is, the changes
/// are listed again before the next press.
pub(super) fn ended(shell: &Shell, op: Op, answer: Result<(), NotEnded>) -> Step {
    let mut next = shell.clone();
    let devices = next
        .chat_mut()
        .map(|chat| &mut chat.contact_devices)
        .ok_or(Refusal::Unexpected)?;
    let Runs::Ending(runs, kind) = devices.runs else {
        return Err(Refusal::Unexpected);
    };
    if runs != op {
        return Err(Refusal::Unexpected);
    }
    devices.runs = Runs::Nothing;
    devices.due = Due::Now;
    if answer.is_ok() {
        devices.ended(kind);
    } else {
        devices.after_failure = true;
        devices.trouble = Some((Trouble::NotSaved(kind), devices.new_focus()));
    }
    Ok((next, ShellEffect::None))
}

/// The wait `op` is over: the buttons can be pressed. A wait that is not the
/// last one is refused.
pub(super) fn settled(shell: &Shell, op: Op) -> Step {
    let mut next = shell.clone();
    let devices = next
        .chat_mut()
        .map(|chat| &mut chat.contact_devices)
        .filter(|devices| devices.wait == Some(op))
        .ok_or(Refusal::Unexpected)?;
    devices.wait = None;
    Ok((next, ShellEffect::None))
}
