// SPDX-License-Identifier: AGPL-3.0-only
//! The inbox loop: it reads the inbox for as long as the account is open, and
//! turns what it reads into events for the UI.
//!
//! - A read returns on a notice of a new message while the notify stream of
//!   the node is up; only while the stream is down does it ask the node again
//!   at the fallback interval. The loop reads again at once after a message
//!   and after a window that ended with none (the window is the wait for the
//!   notice, not a poll); it sleeps only after the errors that mean the node
//!   cannot answer.
//! - A read holds the gate of the loop, so a step that must not be overtaken
//!   by a read (an add and its confirm, a send and its page read) can hold
//!   it too.
//! - A command of the person ends a quiet read at once (`commands`). The loop
//!   then reads the inbox to empty with reads that wait for nothing and that no
//!   command ends. So the inbox is read between any two quiet reads that were
//!   ended, however fast the commands come. The ticks end no read.
//! - The own node sees the time of every read, so a command moves none: the
//!   read after one that a command ended starts when that one would have ended,
//!   one window after it began, and so does the read after an empty inbox.
//!   Commands run in the pauses. The retries keep to the same clock
//!   (`Shared::next_read`).
//! - The node may serve the mailbox and not the queue for first messages, and it
//!   may leave a read without an answer. So the end of a window says nothing of
//!   the node by itself: after each read that ended the library is asked what the
//!   reads of both came to, which asks no node, and [`Sources::link`] makes the
//!   state of the link of it. A read that was cut asks nothing and changes
//!   nothing. Only a mailbox that failed adds a pause: a silent node was waited for
//!   already, one window long.
//! - The error of a window can also be the one of a contact: a message waits for
//!   the device list of its sender, and no node gives it. So the error alone says
//!   nothing of the own node either.
//! - A stored message is announced by its sender only: the history is the one
//!   place a screen reads stored text from, so each row shows once and in
//!   order. A message that could not be stored, and one from a sender this
//!   device cannot name, carry their text, for this session only.
//! - The text leaves the wiping buffer of the library as a `String` inside
//!   [`MessageText`]; the buffer is dropped at once.
//! - When the account is gone (device removed, closed) the loop ends and tells
//!   the ticks to stop. Any other error ends nothing: the loop reads again.
//! - The quit stops the loop by aborting its task. A read that is cut, by the
//!   quit or by a command, parks its message in the library, and the next read
//!   gives it first; nothing is lost.
//! - A message this device cannot name, and one with no text, may be a new
//!   message request: the UI is told to read the list again, by an event that
//!   names no account.
//! - A message of the own account, named for a linked device, gives no event:
//!   it is no contact.
//! - No line is logged, and no text of an error is read.

use std::rc::Rc;
use std::time::Duration;

use pigeon_sdk::{AccountId, HandleError, InboxOutcome};
use tokio::sync::Mutex;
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
    /// The gate each read holds.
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

    /// A read ended, and the library says `sources` of the inbox. `None` when it
    /// said nothing: the UI keeps what it was told.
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
    /// Pause this long, then read again.
    Pause(Duration),
    /// Stop: the account is gone (device removed, account closed), so nothing
    /// else of the runtime has work left either.
    Gone,
}

/// What one read came to.
enum Read {
    /// The library gave a message or an error.
    Ended(Result<InboxOutcome, HandleError>),
    /// A command of the person ended the quiet read, or runs already.
    Cut,
    /// A window ended with no message, and the mailbox did not fail. What the
    /// library says of the inbox after it, when it answered.
    Quiet(Option<Sources>),
    /// A read that waits for nothing found the inbox empty, and what the library
    /// says of the inbox after it.
    Empty(Sources),
    /// A read that waits for nothing could not read the mailbox.
    MailboxFailed,
    /// A read that waits for nothing had no answer for a whole window. That says
    /// nothing about the node: a command that takes long goes before the read.
    /// The quiet read that comes next tells whether the node answers.
    Late,
}

impl<A: Outbox> Reading<A> {
    /// Waits for a message for one window, or until a command of the person
    /// runs. `asked` is set when the node is asked.
    async fn quiet(&self, commands: &Commands, asked: &mut Instant) -> Read {
        let _held = self.gate.lock().await;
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
            () = commands.one_runs() => return Read::Cut,
        };
        let Err(error) = &ended else {
            return Read::Ended(ended);
        };
        // Asked with the gate held, so no other read comes between.
        match inbox_error(error) {
            InboxError::Idle => Read::Quiet(self.sources().await),
            InboxError::Unreachable => match self.account.sources(self.rid).await {
                Ok(sources) if sources.mailbox_failed() => Read::Ended(ended),
                // The error is an old one of the queue, or one of a contact.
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

    /// Reads the inbox once and waits for no message. No command ends this
    /// read, so its time has an end of its own. `asked` is set as in
    /// [`Self::quiet`].
    async fn catch_up(&self, asked: &mut Instant) -> Read {
        let _held = self.gate.lock().await;
        *asked = Instant::now();
        let read = async {
            match self.account.poll(self.rid).await {
                Ok(Some(outcome)) => Read::Ended(Ok(outcome)),
                // A mailbox that could not be read gives no message either.
                Ok(None) => match self.account.sources(self.rid).await {
                    Ok(sources) if sources.link() == LinkState::Unreachable => Read::MailboxFailed,
                    Ok(sources) => Read::Empty(sources),
                    Err(error) => Read::Ended(Err(error)),
                },
                Err(error) => Read::Ended(Err(error)),
            }
        };
        tokio::time::timeout(RECEIVE_WINDOW, read)
            .await
            .unwrap_or(Read::Late)
    }

    /// Waits until the window of the read that began at `asked` is over, as
    /// that read would have with no command. A retry that waits for the same
    /// instant takes the gate first, as the one that waited behind that read
    /// would have.
    async fn rest_of_the_window(&self, asked: Instant) {
        let next = asked + RECEIVE_WINDOW;
        self.shared.borrow_mut().next_read = Some(next);
        tokio::time::sleep_until(next).await;
        tokio::task::yield_now().await;
    }
}

/// Reads the inbox until the account cannot be read any more, or until the
/// quit aborts the task.
pub(super) async fn run<A: Outbox>(reading: Reading<A>) {
    let commands = reading.shared.borrow().commands.clone();
    // The answer of the open told the UI that the link is up.
    let mut link = Link {
        told: LinkState::Connected,
        another: false,
    };
    let mut backoff = BACKOFF_START;
    // A quiet read was cut, and the inbox was not read to empty since.
    let mut behind = false;
    // When the last read asked the node.
    let mut asked = Instant::now();
    // The library waits inside a quiet read: on the notice while the stream is
    // up, at the fallback interval while it is down.
    loop {
        let catching_up = behind;
        let read = if catching_up {
            reading.catch_up(&mut asked).await
        } else {
            reading.quiet(&commands, &mut asked).await
        };
        let after = match read {
            Read::Cut => {
                behind = true;
                reading.rest_of_the_window(asked).await;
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
                reading.rest_of_the_window(asked).await;
                After::Again
            }
            Read::Late => {
                behind = false;
                reading.rest_of_the_window(asked).await;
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
                if catching_up {
                    reading.rest_of_the_window(asked).await;
                }
                tokio::time::sleep(pause).await;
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
/// envelope rule of the library makes that impossible; nothing is shown).
pub(super) fn text_of(bytes: &[u8]) -> Option<MessageText> {
    std::str::from_utf8(bytes)
        .ok()
        .map(|text| MessageText::new(text.to_owned()))
}

/// The event of a message from `from`: none for a message of the own account,
/// which the library names for a message of a linked device and which is no
/// contact. The library never stores such a message and reports no history
/// error for it, so none of its text is left unsaved. `unsaved` says why the
/// message was not stored, `None` for one that was. `own` is `None` when no
/// account is open.
fn message_event(
    own: Option<AccountKey>,
    from: AccountKey,
    unsaved: Option<NotSavedWhy>,
    text: &[u8],
) -> Option<ChatEvent> {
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
/// tells the node it can let go of it.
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
