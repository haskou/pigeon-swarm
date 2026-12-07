// SPDX-License-Identifier: AGPL-3.0-only
//! The inbox loop: it reads the inbox in short windows, for as long as the
//! account is open, and turns what it reads into events for the UI.
//!
//! - A read holds the gate of the loop, so a step that must not be overtaken
//!   by a read (an add and its confirm, a send and its page read) can hold
//!   it too.
//! - A stored message is announced by its sender. When the sender is the
//!   contact whose chat the screen shows (the one whose newest page it asked
//!   for last), the newest page of that history is read before the gate is
//!   let go: the owner thread of the library runs one command at a time, so a
//!   page the screen asked for after the event would wait behind the next
//!   read, a whole receive window. The history stays the one place stored
//!   text comes from, so each row shows once and in order. A page that could
//!   not be read leaves the event without one, and the screen reads it
//!   itself. A message of another chat reads no page: the screen would not
//!   use it.
//! - A message that could not be stored, and one from a sender this device
//!   cannot name, carry their text, for this session only.
//! - The text leaves the wiping buffer of the library as a `String` inside
//!   [`MessageText`]; the buffer is dropped at once.
//! - The quit stops the loop by aborting its task. A read that is cut parks
//!   its message in the library; nothing is lost.
//! - A sender the library named joins the contacts of this session (the
//!   own account, named for a message of a linked device, never does).
//! - No line is logged, and no text of an error is read.

use std::rc::Rc;
use std::time::Duration;

use pigeon_sdk::{Handle, HandleError, InboxOutcome, NetworkId, NodeRoles, ReceiverId};
use tokio::sync::Mutex;

use super::mapping::{InboxError, inbox_error};
use super::session::{Held, SharedState, key_of};
use super::talk;
use super::timing::{BACKOFF_START, BUSY_PAUSE, RECEIVE_INTERVAL, RECEIVE_WINDOW, next_backoff};
use crate::port::chat::{
    AccountKey, ChatEvent, HistoryFault, HistorySlice, LinkState, MessageText,
};

/// What the loop reads with.
pub(super) struct Reading {
    /// The state of the runtime.
    pub(super) shared: SharedState,
    /// The open account.
    pub(super) handle: Handle,
    /// The network of the inbox.
    pub(super) network: NetworkId,
    /// The node roles of the inbox.
    pub(super) roles: NodeRoles,
    /// The inbox.
    pub(super) rid: ReceiverId,
    /// The gate each read holds.
    pub(super) gate: Rc<Mutex<()>>,
}

/// The state of the link the UI was told last. An event goes out only when
/// it changes: an outage is announced once.
struct Link {
    /// The state the UI knows.
    told: LinkState,
}

impl Link {
    /// Tells the UI `state`, unless it knows it already.
    fn set(&mut self, shared: &SharedState, state: LinkState) {
        if self.told != state {
            self.told = state;
            shared.borrow().emit(ChatEvent::Link(state));
        }
    }
}

/// What the loop does after one read.
enum After {
    /// Read again at once.
    Again,
    /// Pause this long, then read again.
    Pause(Duration),
    /// Stop: the account cannot be read any more.
    Stop,
}

/// Reads the inbox until the account cannot be read any more, or until the
/// quit aborts the task.
pub(super) async fn run(mut reading: Reading) {
    // The answer of the open told the UI that the link is up.
    let mut link = Link {
        told: LinkState::Connected,
    };
    let mut backoff = BACKOFF_START;
    // A new inbox is opened once between two reads that worked: a node that
    // forgets each new one is waited for, not asked again at once.
    let mut republished = false;
    loop {
        let (read, page) = read_under_gate(
            &reading.gate,
            reading
                .handle
                .receive(reading.rid, RECEIVE_WINDOW, RECEIVE_INTERVAL),
            |read| stored_from(&reading.shared, read),
            |from| talk::page(&reading.shared, from, None),
        )
        .await;
        let after = match read {
            Ok(outcome) => {
                backoff = BACKOFF_START;
                republished = false;
                link.set(&reading.shared, LinkState::Connected);
                deliver(&reading, outcome, page).await;
                After::Again
            }
            Err(error) => match inbox_error(&error) {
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
            },
        };
        match after {
            After::Again => {}
            After::Pause(pause) => tokio::time::sleep(pause).await,
            After::Stop => return,
        }
    }
}

/// Runs `receive`, one read of the inbox, holding `gate`. A read for which
/// `stored` names a sender (a message stored in the history of the chat the
/// screen shows) has the newest page of that sender read (`newest`) before
/// the gate is let go: no send and no next read is queued between the two.
/// The page is `None` when `stored` named no sender, or when the page could
/// not be read.
pub(super) async fn read_under_gate<R, F>(
    gate: &Mutex<()>,
    receive: impl Future<Output = R>,
    stored: impl FnOnce(&R) -> Option<AccountKey>,
    newest: impl FnOnce(AccountKey) -> F,
) -> (R, Option<HistorySlice>)
where
    F: Future<Output = Result<HistorySlice, HistoryFault>>,
{
    let _held = gate.lock().await;
    let read = receive.await;
    let page = match stored(&read) {
        Some(from) => newest(from).await.ok(),
        None => None,
    };
    (read, page)
}

/// The sender of the message `read` brought whose newest page is read with
/// it: see [`page_for`].
fn stored_from(
    shared: &SharedState,
    read: &Result<InboxOutcome, HandleError>,
) -> Option<AccountKey> {
    let Ok(InboxOutcome::Message(_, sender)) = read else {
        return None;
    };
    let account = sender.account_id();
    let mut state = shared.borrow_mut();
    let session = state.session.as_mut()?;
    let (own, open) = (session.own, session.open_chat);
    page_for(
        &mut session.accounts,
        own,
        key_of(&account),
        account,
        sender.history_error().is_none(),
        open,
    )
}

/// The sender `from`, of the account `account`, of a message: it joins the
/// contacts `held` here, before its page is read and before the UI hears of
/// it, so the list the UI reads holds it (`own`, the own account named for a
/// message of a linked device, never does). `from` is given back, for its
/// newest page to be read with the message, only when the library stored the
/// message in the history (`saved`) and `open` is `from`: the chat the screen
/// shows is the only one that uses that page.
pub(super) fn page_for<A: Copy>(
    held: &mut Held<A>,
    own: AccountKey,
    from: AccountKey,
    account: A,
    saved: bool,
    open: Option<AccountKey>,
) -> Option<AccountKey> {
    held.hear(from, account, own);
    (saved && from != own && open == Some(from)).then_some(from)
}

/// The step after a read that gave no message.
async fn on_error(
    reading: &mut Reading,
    link: &mut Link,
    backoff: &mut Duration,
    error: InboxError,
) -> After {
    match error {
        InboxError::Idle => {
            *backoff = BACKOFF_START;
            link.set(&reading.shared, LinkState::Connected);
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
            After::Stop
        }
        InboxError::Closed => {
            link.set(&reading.shared, LinkState::Closed);
            After::Stop
        }
        InboxError::UnknownReceiver => republish(reading, link).await,
    }
}

/// Opens a new inbox when the node no longer knows this one. An inbox that
/// cannot open any more ends the loop: the account cannot be read.
async fn republish(reading: &mut Reading, link: &mut Link) -> After {
    let Ok(rid) = reading
        .handle
        .publish_inbox(&reading.network, &reading.roles)
        .await
    else {
        link.set(&reading.shared, LinkState::Closed);
        return After::Stop;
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

/// Turns one read into an event, a stored message with `page`, the newest
/// page of its sender read after it when its chat is the one the screen
/// shows, and tells the node it can let go of it.
/// The sender joined the contacts of this session in [`stored_from`].
async fn deliver(reading: &Reading, outcome: InboxOutcome, page: Option<HistorySlice>) {
    let event = match outcome {
        InboxOutcome::Message(text, sender) => {
            let from = key_of(&sender.account_id());
            if sender.history_error().is_none() {
                Some(ChatEvent::Received { from, page })
            } else {
                text_of(&text).map(|text| ChatEvent::ReceivedNotSaved { from, text })
            }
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
    let _ = reading.handle.confirm_delivered(reading.rid).await;
}

#[cfg(test)]
mod tests;
