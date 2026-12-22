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
//! - A stored message is announced by its sender only: the history is the one
//!   place a screen reads stored text from, so each row shows once and in
//!   order. A message that could not be stored, and one from a sender this
//!   device cannot name, carry their text, for this session only.
//! - The text leaves the wiping buffer of the library as a `String` inside
//!   [`MessageText`]; the buffer is dropped at once.
//! - When the account is gone (device removed, closed) the loop ends and tells
//!   the ticks to stop; a new inbox that cannot open ends the loop only.
//! - The quit stops the loop by aborting its task. A read that is cut parks its
//!   message in the library; nothing is lost.
//! - A message of the own account, named for a linked device, gives no event:
//!   it is no contact.
//! - No line is logged, and no text of an error is read.

use std::rc::Rc;
use std::time::Duration;

use pigeon_sdk::{HandleError, InboxOutcome, NetworkId, NodeRoles};
use tokio::sync::Mutex;

use super::account::Account;
use super::mapping::{InboxError, inbox_error};
use super::own_node;
use super::session::{SharedState, key_of};
use super::timing::{
    BACKOFF_START, BUSY_PAUSE, FALLBACK_POLL_INTERVAL, RECEIVE_WINDOW, next_backoff,
};
use crate::port::chat::{AccountKey, ChatEvent, LinkState, MessageText, NodeAnswer};

/// What the loop reads with.
pub(super) struct Reading<A: Account> {
    /// The state of the runtime.
    pub(super) shared: SharedState<A>,
    /// The open account.
    pub(super) account: A,
    /// The network of the inbox.
    pub(super) network: NetworkId,
    /// The node roles of the inbox.
    pub(super) roles: NodeRoles,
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
            shared.borrow().emit(ChatEvent::Link(state));
        }
    }

    /// A read worked: the own node answered.
    fn answered<A: Account>(&mut self, shared: &SharedState<A>) {
        self.set(shared, LinkState::Connected);
        if self.another {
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
    /// Stop reading: this inbox cannot be read any more, the account is still
    /// open.
    Stop,
    /// Stop: the account is gone (device removed, account closed), so nothing
    /// else of the runtime has work left either.
    Gone,
}

/// Reads the inbox until the account cannot be read any more, or until the
/// quit aborts the task.
pub(super) async fn run<A: Account>(mut reading: Reading<A>) {
    // The answer of the open told the UI that the link is up.
    let mut link = Link {
        told: LinkState::Connected,
        another: false,
    };
    let mut backoff = BACKOFF_START;
    // A new inbox is opened once between two reads that worked: a node that
    // forgets each new one is waited for, not asked again at once.
    let mut republished = false;
    // The library waits inside the read: on the notice while the stream is up,
    // at the fallback interval while it is down.
    loop {
        let read = {
            let _held = reading.gate.lock().await;
            reading
                .account
                .receive(reading.rid, RECEIVE_WINDOW, FALLBACK_POLL_INTERVAL)
                .await
        };
        let after = match read {
            Ok(outcome) => {
                backoff = BACKOFF_START;
                republished = false;
                link.answered(&reading.shared);
                deliver(&reading, outcome).await;
                After::Again
            }
            Err(error) => {
                link.failed(&reading.shared, &error);
                match inbox_error(&error) {
                    InboxError::UnknownReceiver if republished => {
                        on_error(&mut reading, &mut link, &mut backoff, InboxError::Other).await
                    }
                    InboxError::UnknownReceiver => {
                        republished = true;
                        republish(&mut reading, &mut link).await
                    }
                    kind => {
                        // A read that found the inbox empty found it known.
                        if kind == InboxError::Idle {
                            republished = false;
                        }
                        on_error(&mut reading, &mut link, &mut backoff, kind).await
                    }
                }
            }
        };
        match after {
            After::Again => {}
            After::Pause(pause) => tokio::time::sleep(pause).await,
            After::Stop => return,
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
async fn on_error<A: Account>(
    reading: &mut Reading<A>,
    link: &mut Link,
    backoff: &mut Duration,
    error: InboxError,
) -> After {
    match error {
        InboxError::Idle => {
            *backoff = BACKOFF_START;
            link.answered(&reading.shared);
            After::Again
        }
        InboxError::Unreachable => {
            link.set(&reading.shared, LinkState::Unreachable);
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
            link.set(&reading.shared, LinkState::DeviceRemoved);
            After::Gone
        }
        InboxError::Closed => {
            link.set(&reading.shared, LinkState::Closed);
            After::Gone
        }
        InboxError::UnknownReceiver => republish(reading, link).await,
    }
}

/// Opens a new inbox when the node no longer knows this one. An inbox that
/// cannot open any more ends the loop: the account cannot be read.
async fn republish<A: Account>(reading: &mut Reading<A>, link: &mut Link) -> After {
    let opened = reading
        .account
        .publish_inbox(&reading.network, &reading.roles)
        .await;
    let rid = match opened {
        Ok(rid) => rid,
        Err(error) => {
            link.failed(&reading.shared, &error);
            link.set(&reading.shared, LinkState::Closed);
            return After::Stop;
        }
    };
    reading.rid = rid;
    if let Some(session) = reading.shared.borrow_mut().session.as_mut() {
        session.rid = Some(rid);
    }
    After::Again
}

/// The text of a message as UTF-8, or `None` for bytes that are not (the
/// envelope rule of the library makes that impossible; nothing is shown).
fn text_of(bytes: &[u8]) -> Option<MessageText> {
    std::str::from_utf8(bytes)
        .ok()
        .map(|text| MessageText::new(text.to_owned()))
}

/// The event of a message from `from`: none for a message of the own account,
/// which the library names for a message of a linked device and which is no
/// contact. The library never stores such a message and reports no history
/// error for it, so none of its text is left unsaved. `own` is `None` when no
/// account is open.
fn message_event(
    own: Option<AccountKey>,
    from: AccountKey,
    saved: bool,
    text: &[u8],
) -> Option<ChatEvent> {
    if own == Some(from) {
        return None;
    }
    if saved {
        Some(ChatEvent::Received { from })
    } else {
        text_of(text).map(|text| ChatEvent::ReceivedNotSaved { from, text })
    }
}

/// Turns one read into an event and tells the node it can let go of it.
async fn deliver<A: Account>(reading: &Reading<A>, outcome: InboxOutcome) {
    let event = match outcome {
        InboxOutcome::Message(text, sender) => {
            let from = key_of(&sender.account_id());
            let own = reading
                .shared
                .borrow()
                .session
                .as_ref()
                .map(|session| session.own);
            message_event(own, from, sender.history_error().is_none(), &text)
        }
        InboxOutcome::UnconfirmedMessage(text) => {
            text_of(&text).map(|text| ChatEvent::Unnamed { text })
        }
        // A grant-only message, or a blob of a linking: nothing to show.
        InboxOutcome::Control | InboxOutcome::Linking(_) => return,
    };
    if let Some(event) = event {
        reading.shared.borrow().emit(event);
    }
    // The node deletes the blob now instead of at the next read. A failure
    // changes nothing: the next read confirms it.
    let _ = reading.account.confirm_delivered(reading.rid).await;
}

#[cfg(test)]
mod tests;
