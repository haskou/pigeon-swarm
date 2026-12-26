// SPDX-License-Identifier: AGPL-3.0-only
//! The inbox loop: it reads the inbox for as long as the account is open, and
//! turns what it reads into events for the UI.
//!
//! - [`run`] waits for messages in quiet reads. A command of the person cuts such
//!   a read, and the loop then reads the inbox to empty ([`Reading::catch_up`]).
//! - While the node cannot be reached it waits for no message
//!   ([`Reading::ask_again`]), and pauses only after a read that failed.
//! - No read starts at the moment of a command, for the own node sees its time:
//!   the loop and the retries share one clock and wait for it in one place
//!   ([`turn_to_read`]).
//! - What the library says of the last reads makes the state of the link, never
//!   the end of a window or its error alone ([`Link::read`]).
//! - [`deliver`] makes the events. A changed list of requests comes from a message
//!   request and from a message with no text only. A message this device cannot
//!   name is shown without a name and changes no list.
//! - No line is logged, and no text of an error is read.

use std::rc::Rc;
use std::time::Duration;

use pigeon_sdk::{AccountId, HandleError, InboxOutcome, SourceRead};
use tokio::sync::{Mutex, MutexGuard};
use tokio::time::Instant;

use super::account::Account;
use super::commands::Commands;
use super::mapping::{InboxError, inbox_error, not_saved_why};
use super::own_node;
use super::retry::Outbox;
use super::session::{SharedState, key_of};
use super::timing::{
    BACKOFF_START, BUSY_PAUSE, FALLBACK_POLL_INTERVAL, RECEIVE_WINDOW, next_backoff,
};
use crate::port::chat::{AccountKey, ChatEvent, LinkState, MessageText, NodeAnswer, NotSavedWhy};

mod sources;

pub(super) use self::sources::Sources;

/// What the loop reads with.
pub(super) struct Reading<A: Account> {
    /// The state of the runtime.
    pub(super) shared: SharedState<A>,
    /// The open account.
    pub(super) account: A,
    /// The inbox.
    pub(super) rid: A::Inbox,
    /// The gate each read holds. A step that no read may overtake (an add and its
    /// confirm, a send and its page read) holds it too.
    pub(super) gate: Rc<Mutex<()>>,
}

/// The state of the link the UI was told last. An event goes out only when
/// it changes: an outage is announced once.
struct Link {
    /// The state the UI knows.
    told: LinkState,
    /// The UI was told that another node answers at the address of the own
    /// node, and not yet that the own node answers again.
    another: bool,
}

impl Link {
    /// Tells the UI `state`, unless it knows it already.
    fn set<A: Account>(&mut self, shared: &SharedState<A>, state: LinkState) {
        if self.told != state {
            self.told = state;
            if let Some(session) = shared.borrow_mut().session.as_mut() {
                session.link_is(state);
            }
            shared.borrow().emit(ChatEvent::Link(state));
        }
    }

    /// A read ended, and the library says `sources` of the inbox. It is asked
    /// after each one: a node can serve the mailbox and not the queue for first
    /// messages, or give no answer, and the end of a window shows neither. `None`
    /// when it said nothing: the UI keeps what it was told.
    fn read<A: Account>(&mut self, shared: &SharedState<A>, sources: Option<&Sources>) {
        let Some(sources) = sources else {
            return;
        };
        self.set(shared, sources.link());
        if self.another && sources.mailbox_answered() {
            self.another = false;
            own_node::tell(shared, NodeAnswer::Itself);
        }
    }

    /// A call to the own node failed with `error`: tells the UI when another
    /// node answered in its place. It is told each time, not on a change only:
    /// the UI may have dropped what it knew, and the pauses bound the events.
    fn failed<A: Account>(&mut self, shared: &SharedState<A>, error: &HandleError) {
        if own_node::another_answered(error) {
            self.another = true;
            own_node::tell(shared, NodeAnswer::Another);
        }
    }
}

/// What the loop does after one read.
enum After {
    /// Read again at once.
    Again,
    /// Pause this long, then read again. Only an error asks for it: the window of
    /// a quiet read is the wait for the notice of a message, and no poll.
    Pause(Duration),
    /// Stop: the account is gone (device removed, account closed), so the ticks
    /// are told to stop too. No other error ends the loop.
    Gone,
}

/// What one read came to.
enum Read {
    /// The library gave a message or an error.
    Ended(Result<InboxOutcome, HandleError>),
    /// A command of the person ended the read, or runs already. The library
    /// is asked nothing and the link stays as it was. A message that the read had
    /// is parked in the library, and the next read gives it first.
    Cut,
    /// A window ended with no message, and the mailbox did not fail. What the
    /// library says of the inbox after it, when it answered. A mailbox that was
    /// silent adds no pause: it was waited for already, one window long.
    Quiet(Option<Sources>),
    /// A read that waits for nothing found the inbox empty, and what the library
    /// says of the inbox after it.
    Empty(Sources),
    /// A read that waits for nothing could not read the mailbox.
    MailboxFailed,
    /// A read that waits for nothing had no answer for a whole window, or ended
    /// with none of the mailbox. That says nothing about the node: a command that
    /// takes long goes before the read, and a slow line can need more time.
    /// The quiet read that comes next tells whether the node answers. While the
    /// node cannot be reached, what the library says after this read tells it.
    Late,
}

impl<A: Outbox> Reading<A> {
    /// Waits for a message for one window, or until a command of the person
    /// runs. A tick ends no read. `asked` is set when the node is asked.
    async fn quiet(&self, commands: &Commands, asked: &mut Instant) -> Read {
        let _held = self.turn().await;
        if commands.any_runs() {
            return Read::Cut;
        }
        *asked = Instant::now();
        let read = self
            .account
            .receive(self.rid, RECEIVE_WINDOW, FALLBACK_POLL_INTERVAL);
        let ended = tokio::select! {
            biased;
            ended = read => ended,
            () = commands.one_runs() => return self.cut(*asked),
        };
        let Err(error) = &ended else {
            return Read::Ended(ended);
        };
        // Asked with the gate held, so no other read comes between.
        match inbox_error(error) {
            InboxError::Idle => Read::Quiet(self.sources().await),
            InboxError::Unreachable => match self.account.sources(self.rid).await {
                Ok(sources) if sources.mailbox_failed() => Read::Ended(ended),
                // The error is an old one of the queue, or one of a contact: a
                // message waits for the device list of its sender.
                Ok(sources) => Read::Quiet(Some(sources)),
                Err(error) => Read::Ended(Err(error)),
            },
            InboxError::Other
            | InboxError::Busy
            | InboxError::DeviceRemoved
            | InboxError::Closed => Read::Ended(ended),
        }
    }

    /// What the last reads of the inbox came to. No node is asked. `None` when
    /// the library did not answer: that says nothing of the node.
    async fn sources(&self) -> Option<Sources> {
        self.account.sources(self.rid).await.ok()
    }

    /// Reads the inbox once and waits for no message. No command ends this read,
    /// so the loop never has two of its own reads cut in a row, however fast the
    /// commands come; a pass of the retries can have one cut between them. So its
    /// time has an end of its own. `asked` is set as in [`Self::quiet`].
    async fn catch_up(&self, asked: &mut Instant) -> Read {
        let _held = self.turn().await;
        self.round(asked).await
    }

    /// Reads the inbox once while the node cannot be reached, or until a command
    /// of the person runs. A read that the window or the command cut is still out
    /// in the library, and the next one goes on with it: after a pause its number
    /// would be too old to be used.
    async fn ask_again(&self, commands: &Commands, asked: &mut Instant) -> Read {
        let _held = self.turn().await;
        if commands.any_runs() {
            return Read::Cut;
        }
        tokio::select! {
            biased;
            read = self.round(asked) => read,
            () = commands.one_runs() => self.cut(*asked),
        }
    }

    /// The turn of the loop to read the inbox.
    async fn turn(&self) -> MutexGuard<'_, ()> {
        turn_to_read(&self.shared, &self.gate, Reader::Loop).await
    }

    /// A command ended the read that began at `asked`.
    fn cut(&self, asked: Instant) -> Read {
        self.shared.borrow_mut().read_was_cut(asked);
        Read::Cut
    }

    /// One read of both places of the inbox that waits for no message, one window
    /// long at most. The caller holds the gate.
    async fn round(&self, asked: &mut Instant) -> Read {
        *asked = Instant::now();
        let read = async {
            let error = match self.account.poll(self.rid).await {
                Ok(Some(outcome)) => return Read::Ended(Ok(outcome)),
                // A mailbox that gave no answer gives no message either.
                Ok(None) => None,
                Err(error) if inbox_error(&error) == InboxError::Unreachable => Some(error),
                Err(error) => return Read::Ended(Err(error)),
            };
            match self.account.sources(self.rid).await {
                Ok(sources) => match sources.mailbox {
                    // The error says whether another node answered.
                    SourceRead::Failed(_) => {
                        error.map_or(Read::MailboxFailed, |error| Read::Ended(Err(error)))
                    }
                    SourceRead::Answered => Read::Empty(sources),
                    // A read that reached its limit on a slow line is here too,
                    // with an error that is no failure of the node.
                    SourceRead::NoAnswer { .. } | SourceRead::NotRead => Read::Late,
                },
                Err(error) => Read::Ended(Err(error)),
            }
        };
        tokio::time::timeout(RECEIVE_WINDOW, read)
            .await
            .unwrap_or(Read::Late)
    }

    /// Keeps every read away until the window of the one that began at `asked` is
    /// over, and gives that time. Commands run until then.
    fn keep_the_window(&self, asked: Instant) -> Instant {
        let end = asked + RECEIVE_WINDOW;
        self.shared.borrow_mut().no_read_before(end);
        end
    }
}

/// Who reads the inbox next.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Reader {
    /// The loop.
    Loop,
    /// A pass of the retries.
    Retries,
}

/// The turn of `reader` to read the inbox: `gate`, held from now on, and never
/// before the next read is due. The one place that waits for that time, which a
/// command can set while this waits for the gate. When both wait for the same time
/// the retries go first, as one that waited behind the read before would have,
/// except after a pass that a command ended ([`leave_next_read_to_the_loop`]).
pub(super) async fn turn_to_read<'gate, A: Account>(
    shared: &SharedState<A>,
    gate: &'gate Mutex<()>,
    reader: Reader,
) -> MutexGuard<'gate, ()> {
    loop {
        // Not held during the wait: a command may need the gate.
        if wait_for_next_read(shared).await && reader == Reader::Loop {
            tokio::task::yield_now().await;
        }
        let held = gate.lock().await;
        if shared.borrow().next_read().is_none() {
            return held;
        }
    }
}

/// Waits until the inbox may be read again; `false` when it may be already.
async fn wait_for_next_read<A: Account>(shared: &SharedState<A>) -> bool {
    let next = shared.borrow().next_read();
    if let Some(next) = next {
        tokio::time::sleep_until(next).await;
    }
    next.is_some()
}

/// Waits until the inbox may be read again, and lets the loop take the gate first
/// when it waits for that time too: passes that commands end, one after the other,
/// would keep it out. It ends at that time also when the loop pauses or is over,
/// and never waits for the gate, which a command can hold or free.
pub(super) async fn leave_next_read_to_the_loop<A: Account>(shared: &SharedState<A>) {
    wait_for_next_read(shared).await;
    // Once more than the loop does in `turn_to_read`.
    for _ in 0..2 {
        tokio::task::yield_now().await;
    }
}

/// Reads the inbox until the account cannot be read any more, or until the
/// quit aborts the task. A read that the quit cuts loses nothing: see
/// [`Read::Cut`].
pub(super) async fn run<A: Outbox>(reading: Reading<A>) {
    let commands = reading.shared.borrow().commands.clone();
    // The answer of the open told the UI that the link is up.
    let mut link = Link {
        told: LinkState::Connected,
        another: false,
    };
    let mut backoff = BACKOFF_START;
    // A command cut a read, and the inbox was not read to empty since.
    let mut behind = false;
    // When the last read asked the node.
    let mut asked = Instant::now();
    // The library waits inside a quiet read: on the notice while the stream is
    // up, at the fallback interval while it is down.
    loop {
        let away = link.told == LinkState::Unreachable;
        let is_quiet = !behind && !away;
        let read = if behind {
            reading.catch_up(&mut asked).await
        } else if away {
            reading.ask_again(&commands, &mut asked).await
        } else {
            reading.quiet(&commands, &mut asked).await
        };
        let after = match read {
            Read::Cut => {
                behind = true;
                reading.keep_the_window(asked);
                After::Again
            }
            Read::Quiet(sources) => {
                behind = false;
                backoff = BACKOFF_START;
                link.read(&reading.shared, sources.as_ref());
                After::Again
            }
            Read::Empty(sources) => {
                behind = false;
                backoff = BACKOFF_START;
                link.read(&reading.shared, Some(&sources));
                reading.keep_the_window(asked);
                After::Again
            }
            Read::Late => {
                behind = false;
                // The mailbox may have answered while the queue is still out.
                if away {
                    link.read(&reading.shared, reading.sources().await.as_ref());
                }
                reading.keep_the_window(asked);
                After::Again
            }
            Read::MailboxFailed => {
                behind = false;
                on_error(
                    &reading.shared,
                    &mut link,
                    &mut backoff,
                    InboxError::Unreachable,
                )
            }
            Read::Ended(Ok(outcome)) => {
                backoff = BACKOFF_START;
                // The message first: a quit during the question must not lose it.
                // It can come from the queue for first messages while the mailbox
                // cannot be read, so the link is asked for and not assumed.
                deliver(&reading.shared, &reading.account, reading.rid, outcome).await;
                link.read(&reading.shared, reading.sources().await.as_ref());
                After::Again
            }
            Read::Ended(Err(error)) => {
                behind = false;
                link.failed(&reading.shared, &error);
                on_error(
                    &reading.shared,
                    &mut link,
                    &mut backoff,
                    inbox_error(&error),
                )
            }
        };
        match after {
            After::Again => {}
            After::Pause(pause) => {
                // A quiet read would have told the error at its end.
                let from = if is_quiet {
                    Instant::now()
                } else {
                    reading.keep_the_window(asked)
                };
                tokio::time::sleep_until(from + pause).await;
            }
            After::Gone => {
                if let Some(session) = reading.shared.borrow_mut().session.as_mut() {
                    session.loop_ended = true;
                }
                return;
            }
        }
    }
}

/// The step after a read that gave no message.
fn on_error<A: Account>(
    shared: &SharedState<A>,
    link: &mut Link,
    backoff: &mut Duration,
    error: InboxError,
) -> After {
    match error {
        // The end of a quiet window, which is no error: see [`Read::Quiet`].
        InboxError::Idle => After::Again,
        InboxError::Unreachable => {
            link.set(shared, LinkState::Unreachable);
            let pause = *backoff;
            *backoff = next_backoff(pause);
            After::Pause(pause)
        }
        InboxError::Other => {
            let pause = *backoff;
            *backoff = next_backoff(pause);
            After::Pause(pause)
        }
        InboxError::Busy => After::Pause(BUSY_PAUSE),
        InboxError::DeviceRemoved => {
            link.set(shared, LinkState::DeviceRemoved);
            After::Gone
        }
        InboxError::Closed => {
            link.set(shared, LinkState::Closed);
            After::Gone
        }
    }
}

/// The text of a message as UTF-8, or `None` for bytes that are not (the
/// envelope rule of the library makes that impossible; nothing is shown). It
/// leaves the wiping buffer of the library here, as a `String` inside
/// [`MessageText`], and the caller drops that buffer at once.
pub(super) fn text_of(bytes: &[u8]) -> Option<MessageText> {
    std::str::from_utf8(bytes)
        .ok()
        .map(|text| MessageText::new(text.to_owned()))
}

/// The event of a message from `from`. A stored one is announced by its sender
/// only: a screen reads stored text from the history and nowhere else, so each
/// row shows once and in order. One that was not stored, for the reason
/// `unsaved`, carries its text, for this session only. `own` is `None` when no
/// account is open.
fn message_event(
    own: Option<AccountKey>,
    from: AccountKey,
    unsaved: Option<NotSavedWhy>,
    text: &[u8],
) -> Option<ChatEvent> {
    // The library names the own account for a message of a linked device. It is no
    // contact, and none of its text is left unsaved: no history error comes with it.
    if own == Some(from) {
        return None;
    }
    match unsaved {
        None => Some(ChatEvent::Received { from }),
        Some(why) => text_of(text).map(|text| ChatEvent::ReceivedNotSaved { from, why, text }),
    }
}

/// Has what a message queued, a confirmation for one, sent by the retries. Its
/// sender is `from`, when it is a contact the library named.
fn heard<A: Account>(shared: &SharedState<A>, from: Option<AccountId>) {
    if let Some(session) = shared.borrow_mut().session.as_mut() {
        session.due.heard(from);
    }
}

/// Turns one read into an event, has what it queued sent at the next tick, and
/// tells the node it can let go of it. The text of a message this device cannot
/// name is shown for this session only.
pub(super) async fn deliver<A: Account>(
    shared: &SharedState<A>,
    account: &A,
    inbox: A::Inbox,
    outcome: InboxOutcome,
) {
    let own = shared
        .borrow()
        .session
        .as_ref()
        .map(|session| key_of(&session.own));
    let (from, event) = match outcome {
        InboxOutcome::Message(text, sender) => {
            let from = sender.account_id();
            let unsaved = sender.history_error().map(not_saved_why);
            let event = message_event(own, key_of(&from), unsaved, &text);
            // The own account is no contact: nothing waits for it.
            ((Some(key_of(&from)) != own).then_some(from), event)
        }
        InboxOutcome::UnconfirmedMessage(text) => {
            (None, text_of(&text).map(|text| ChatEvent::Unnamed { text }))
        }
        // The library keeps the text with the request. Nothing is announced:
        // the list is read again, and the texts of this account.
        InboxOutcome::MessageRequest { account } => {
            let from = Some(key_of(&account));
            (None, Some(ChatEvent::RequestsChanged { from }))
        }
        // A grant-only message has nothing to show; its sender may be one the
        // person has not accepted yet.
        InboxOutcome::Control => {
            heard(shared, None);
            let changed = ChatEvent::RequestsChanged { from: None };
            shared.borrow().emit(changed);
            return;
        }
        // A blob of a linking: nothing to show.
        InboxOutcome::Linking(_) => {
            heard(shared, None);
            return;
        }
    };
    heard(shared, from);
    if let Some(event) = event {
        shared.borrow().emit(event);
    }
    // The node deletes the blob now instead of at the next read. A failure
    // changes nothing: the next read confirms it.
    let _ = account.confirm_delivered(inbox).await;
}

#[cfg(test)]
mod tests;
