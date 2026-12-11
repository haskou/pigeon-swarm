// SPDX-License-Identifier: AGPL-3.0-only
//! The calls of the chat port that talk: a page of the history and a send,
//! and the two steps of the tick that follow the sends of this run.
//!
//! A send goes to a target of one of two kinds. A contact whose own card the
//! person pasted in this session is written to at that card. Any other
//! contact is written to at the target the library makes of a held contact
//! (`target_of_contact`): it names no node of the contact's mailbox, so the
//! library sends through the introduction queue and never writes a mailbox at
//! a node the contact did not name. The client builds no card itself.
//!
//! This file is the only one that calls `send` and `resend_queued`, and each
//! takes a [`MessagingTarget`] made by [`target_for`].
//!
//! - The history is the one source of stored text. A row sits at the place
//!   the library gives it: the returned cursor of its page, plus its rank.
//! - A send holds the gate of the inbox loop from the send to the page read
//!   after it: the owner thread of the library runs one command at a time,
//!   so a read of the inbox queued in between would hold the send's answer
//!   back by a whole receive window. The send waits at most for the one read
//!   in flight; the loop reads again once the send let go.
//! - One send at a time: the row a send stored is the newest own row after
//!   the end of the newest page read of that contact before it (kept by
//!   every newest page read, so a send asks for no read before it; read
//!   once when no page was read yet, or when the read after the last send
//!   failed). A send this device did not store names no row: an own row
//!   from an old end on is an earlier send's. When a read around the send
//!   fails, the answer says it was stored at a place it cannot say; a
//!   failed read never makes a stored message "not sent".
//! - "Sent" means a node took a copy. A copy no node took waits in the
//!   outbox of the library; the tick sends it again. The tick follows a send
//!   until each copy is confirmed, failed or dropped, so a copy that no
//!   contact ever confirms ends as "not delivered".
//!   A send asks for no resend before it: the next tick sends again the
//!   copies of every contact a send was tried to since the last tick, which
//!   covers copies an earlier run queued, also when the send failed. Those
//!   copies go out after the new message, not before it.
//! - Text leaves the wiping buffer of the library as a `String` inside
//!   [`MessageText`]; the buffer is dropped at once. Nothing is logged.

use std::collections::{HashMap, HashSet};

use pigeon_sdk::handle::{HistoryCursor, HistoryDirection, HistoryPage, HistoryPageSize};
use pigeon_sdk::messenger::Delivery as Took;
use pigeon_sdk::{
    AccountId, ContactCard, Handle, HandleError, MessageId, MessagingTarget, NetworkId,
    OutgoingText, ReceiverId,
};

use super::super::connector;
use super::calls::roles_of;
use super::mapping::{
    Copy, copy_of, fold_copies, fold_report, history_fault, outgoing_fault, send_fault, settled,
};
use super::session::{SendTrack, SharedState};
use crate::port::chat::{
    AccountKey, ChatEvent, Delivery, Direction, HistoryFault, HistoryPosition, HistorySlice, Line,
    MessageText, SendFault, SendOutcome, SendRef,
};

/// The rows of one page of the history: the default of the library.
const HISTORY_PAGE_ROWS: usize = 50;

/// The page size of the history, or `None` when the library refuses it.
fn page_size() -> Option<HistoryPageSize> {
    HistoryPageSize::new(HISTORY_PAGE_ROWS).ok()
}

/// The target a message to the contact `account` goes to: the card the
/// contact issued itself when the person pasted one this session, else the
/// target the library makes of the held contact at `node`, the node of this
/// account. The library reads its store only; no node is asked.
///
/// # Errors
/// [`SendFault::Unclassified`] when `node` is no node address, or the fault
/// of the library when it makes no target: the account is no contact.
pub(super) async fn target_for(
    handle: &Handle,
    account: &AccountId,
    card: Option<ContactCard>,
    node: &str,
) -> Result<MessagingTarget, SendFault> {
    if let Some(card) = card {
        return Ok(MessagingTarget::from(card));
    }
    let roles = roles_of(node).ok_or(SendFault::Unclassified)?;
    handle
        .target_of_contact(account, &roles)
        .await
        .map_err(|error| send_fault(&error))
}

/// The places of the `count` rows of a page whose returned cursor is
/// `next`, oldest first: the library returns as the cursor the place of the
/// oldest row of the page (none when it is 0).
pub(super) fn places(next: Option<u64>, count: usize) -> Vec<u64> {
    let first = next.unwrap_or(0);
    (0..count)
        .map(|rank| first + u64::try_from(rank).unwrap_or(u64::MAX))
        .collect()
}

/// The port call `page`.
pub(super) async fn page(
    shared: &SharedState,
    key: AccountKey,
    older: Option<HistoryPosition>,
) -> Result<HistorySlice, HistoryFault> {
    let (handle, account) = {
        let state = shared.borrow();
        let session = state.session.as_ref().ok_or(HistoryFault::Unclassified)?;
        let account = *session
            .accounts
            .get(&key)
            .ok_or(HistoryFault::Unclassified)?;
        (session.handle.clone(), account)
    };
    let size = page_size().ok_or(HistoryFault::Unclassified)?;
    let cursor = older.map(|place| HistoryCursor::new(place.value()));
    let slice = read_page(&handle, &account, cursor, size).await?;
    if older.is_none() {
        keep_end(shared, key, &slice);
    }
    Ok(slice)
}

/// The place after the newest row of `slice`, a newest page: 0 for an
/// empty history.
pub(super) fn end_of_slice(slice: &HistorySlice) -> u64 {
    slice
        .lines
        .last()
        .map_or(0, |line| line.at.value().saturating_add(1))
}

/// Keeps the end of `slice`, a newest page of `key`, for the next send.
fn keep_end(shared: &SharedState, key: AccountKey, slice: &HistorySlice) {
    if let Some(session) = shared.borrow_mut().session.as_mut() {
        keep_or_forget_end(&mut session.ends, key, Some(slice));
    }
}

/// The end kept for `key`, if a newest page of it was read.
fn kept_end(shared: &SharedState, key: AccountKey) -> Option<u64> {
    shared
        .borrow()
        .session
        .as_ref()
        .and_then(|session| end_for_send(&session.ends, key))
}

/// The end in `ends` the next send to `key` starts from; `None` when it
/// must be read before the send.
pub(super) fn end_for_send(ends: &HashMap<AccountKey, u64>, key: AccountKey) -> Option<u64> {
    ends.get(&key).copied()
}

/// Keeps in `ends` the end of `after`, a newest page of `key`; forgets the
/// end of `key` when the read failed (`None`), so the next send to it reads
/// its end anew instead of starting from before a send it did not see.
pub(super) fn keep_or_forget_end(
    ends: &mut HashMap<AccountKey, u64>,
    key: AccountKey,
    after: Option<&HistorySlice>,
) {
    match after {
        Some(slice) => {
            ends.insert(key, end_of_slice(slice));
        }
        None => {
            ends.remove(&key);
        }
    }
}

/// Marks `key` in `due`: the next tick sends again the copies an earlier
/// run queued for it. A send marks it before it is tried, so a send that
/// fails still has them sent again.
pub(super) fn mark_due(due: &mut HashSet<AccountKey>, key: AccountKey) {
    due.insert(key);
}

/// What a resend of the copies of `key` came to: one that `went` clears it
/// from `due`; one that failed leaves it for the next tick.
pub(super) fn resend_done(due: &mut HashSet<AccountKey>, key: AccountKey, went: bool) {
    if went {
        due.remove(&key);
    }
}

/// The page of `account` that ends before `cursor`. A history that became
/// shorter than the cursor is read from its newest page, marked reset.
async fn read_page(
    handle: &Handle,
    account: &AccountId,
    cursor: Option<HistoryCursor>,
    size: HistoryPageSize,
) -> Result<HistorySlice, HistoryFault> {
    match handle.history_page(account, cursor, size).await {
        Ok(page) => Ok(slice_of(page, false)),
        Err(HandleError::HistoryCursorOutOfRange) => handle
            .history_page(account, None, size)
            .await
            .map(|page| slice_of(page, true))
            .map_err(|error| history_fault(&error)),
        Err(error) => Err(history_fault(&error)),
    }
}

/// The lines of `page`, oldest first, each at its place. A row whose text is
/// not UTF-8 (the envelope rule of the library makes that impossible) keeps
/// its place and shows nothing.
fn slice_of(page: HistoryPage, reset: bool) -> HistorySlice {
    let (messages, next) = page.into_parts();
    let places = places(next.map(HistoryCursor::value), messages.len());
    let lines = messages
        .into_iter()
        .rev()
        .zip(places)
        .filter_map(|(message, place)| {
            let direction = match message.direction() {
                HistoryDirection::Sent => Direction::Sent,
                HistoryDirection::Received => Direction::Received,
            };
            let time_ms = message.time_ms();
            let bytes = message.into_text();
            let text = std::str::from_utf8(&bytes).ok()?.to_owned();
            Some(Line {
                at: HistoryPosition::new(place),
                direction,
                time_ms,
                text: MessageText::new(text),
            })
        })
        .collect();
    HistorySlice { lines, reset }
}

/// What a send needs, copied out of the session.
struct Talk {
    /// The open account.
    handle: Handle,
    /// The inbox the send writes from.
    rid: ReceiverId,
    /// The account of the contact.
    account: AccountId,
    /// Where the message goes.
    target: MessagingTarget,
    /// One send at a time.
    lock: std::rc::Rc<tokio::sync::Mutex<()>>,
    /// The gate of the inbox loop.
    gate: std::rc::Rc<tokio::sync::Mutex<()>>,
}

/// What a send to `key` needs, or why it cannot go.
async fn talk_of(shared: &SharedState, key: AccountKey) -> Result<Talk, SendFault> {
    let (handle, rid, account, card, node, lock, gate) = {
        let state = shared.borrow();
        let session = state.session.as_ref().ok_or(SendFault::Closed)?;
        (
            session.handle.clone(),
            session.rid.ok_or(SendFault::Unclassified)?,
            *session.accounts.get(&key).ok_or(SendFault::Unclassified)?,
            session.cards.get(&key).cloned(),
            session.node.clone(),
            std::rc::Rc::clone(&session.send_lock),
            std::rc::Rc::clone(&session.loop_gate),
        )
    };
    let target = target_for(&handle, &account, card, &node).await?;
    Ok(Talk {
        handle,
        rid,
        account,
        target,
        lock,
        gate,
    })
}

/// Runs `step`, the calls of one send, holding `lock` (one send at a time)
/// and then `gate`, the gate of the inbox loop, so no read of the inbox is
/// queued in front of any of them. The lock comes first: no path takes the
/// gate and then the lock.
pub(super) async fn one_send<T>(
    lock: &tokio::sync::Mutex<()>,
    gate: &tokio::sync::Mutex<()>,
    step: impl Future<Output = T>,
) -> T {
    let _one_at_a_time = lock.lock().await;
    let _no_read = gate.lock().await;
    step.await
}

/// The port call `send`.
pub(super) async fn send(
    shared: &SharedState,
    key: AccountKey,
    text: MessageText,
) -> Result<SendOutcome, SendFault> {
    let talk = talk_of(shared, key).await?;
    let network = connector::public_network().ok_or(SendFault::Unclassified)?;
    let size = page_size().ok_or(SendFault::Unclassified)?;
    let outgoing = OutgoingText::new(text.as_text().as_bytes().to_vec()).map_err(outgoing_fault)?;
    drop(text);
    let (lock, gate) = (
        std::rc::Rc::clone(&talk.lock),
        std::rc::Rc::clone(&talk.gate),
    );
    one_send(
        &lock,
        &gate,
        send_held(shared, key, &talk, &network, size, outgoing),
    )
    .await
}

/// The calls of the send of `outgoing` to `key`, under the send lock and the
/// gate of the inbox loop.
async fn send_held(
    shared: &SharedState,
    key: AccountKey,
    talk: &Talk,
    network: &NetworkId,
    size: HistoryPageSize,
    outgoing: OutgoingText,
) -> Result<SendOutcome, SendFault> {
    let end = match kept_end(shared, key) {
        Some(end) => Some(end),
        None => end_of(&talk.handle, &talk.account).await,
    };
    if let Some(session) = shared.borrow_mut().session.as_mut() {
        mark_due(&mut session.resend_due, key);
    }
    let report = talk
        .handle
        .send(talk.rid, &talk.target, network, outgoing)
        .await
        .map_err(|error| send_fault(&error))?;
    let devices: Vec<Took> = report
        .devices()
        .iter()
        .map(|(_, took)| took.clone())
        .collect();
    let delivery = fold_report(&devices);
    let copies: Vec<MessageId> = report.copies().iter().map(|copy| copy.id).collect();
    let warned = report.identity_changed();
    // The text is written with the first copy of the send: no copy, no row.
    let saved = !copies.is_empty();
    if let Some(fault) = unsent(saved) {
        return Err(fault);
    }
    let after = read_page(&talk.handle, &talk.account, None, size)
        .await
        .ok();
    if let Some(session) = shared.borrow_mut().session.as_mut() {
        keep_or_forget_end(&mut session.ends, key, after.as_ref());
    }
    // A read that failed gives no row: the answer says the message was
    // stored at a place it cannot say, and the shell finds the row on its
    // next page. A read never turns a stored message into one not sent.
    let row = row_of_send(saved, end, after.as_ref());
    let slice = after.unwrap_or_default();
    let send = track(shared, key, copies, delivery);
    Ok(SendOutcome {
        send,
        row,
        delivery,
        warned,
        saved,
        slice,
    })
}

/// Why a send that this device stored when `saved` is not sent; `None` when it
/// was stored. Every copy of a send is queued with the text, so a send with no
/// copy has neither stored nor sent anything.
pub(super) const fn unsent(saved: bool) -> Option<SendFault> {
    if saved {
        None
    } else {
        Some(SendFault::NotSent)
    }
}

/// The row a send stored: the newest own row of `after`, the newest page read
/// after the send, from `end`, the place after the newest row read before it.
/// `None` when either read failed or no own row shows from there.
pub(super) fn stored_row(
    end: Option<u64>,
    after: Option<&HistorySlice>,
) -> Option<HistoryPosition> {
    let end = end?;
    after?
        .lines
        .iter()
        .rev()
        .find(|line| line.direction == Direction::Sent && line.at.value() >= end)
        .map(|line| line.at)
}

/// The row a send stored: none when this device stored nothing (`saved`
/// false), whatever own row shows from `end` on, for that row is the one of
/// an earlier send; else [`stored_row`].
pub(super) fn row_of_send(
    saved: bool,
    end: Option<u64>,
    after: Option<&HistorySlice>,
) -> Option<HistoryPosition> {
    if saved { stored_row(end, after) } else { None }
}

/// The port call `delivery`: the state the runtime holds for `send`. It asks
/// the account library for nothing.
pub(super) fn delivery(shared: &SharedState, send: SendRef) -> Option<Delivery> {
    let state = shared.borrow();
    state
        .session
        .as_ref()
        .and_then(|session| session.sends.get(&send))
        .map(|track| track.folded)
}

/// The place after the newest row of the history of `account`, or `None`
/// when it cannot be read.
async fn end_of(handle: &Handle, account: &AccountId) -> Option<u64> {
    let one = HistoryPageSize::new(1).ok()?;
    let page = handle.history_page(account, None, one).await.ok()?;
    let count = u64::try_from(page.messages().len()).ok()?;
    Some(page.next_cursor().map_or(0, HistoryCursor::value) + count)
}

/// Sends again the copies for `account` that no node took, to `target`.
async fn resend(
    handle: &Handle,
    rid: ReceiverId,
    account: &AccountId,
    target: &MessagingTarget,
    network: &NetworkId,
) -> Result<(), HandleError> {
    handle
        .resend_queued(rid, account, target, network)
        .await
        .map(|_| ())
}

/// Keeps the send for the tick and gives its number.
fn track(
    shared: &SharedState,
    account: AccountKey,
    copies: Vec<MessageId>,
    folded: Delivery,
) -> SendRef {
    let mut state = shared.borrow_mut();
    let Some(session) = state.session.as_mut() else {
        return SendRef::new(u64::MAX);
    };
    let send = SendRef::new(session.next_send);
    session.next_send = session.next_send.wrapping_add(1);
    session.sends.insert(
        send,
        SendTrack {
            account,
            settled: copies.is_empty(),
            copies,
            folded,
        },
    );
    send
}

/// The contacts whose copies the tick sends again, each once, in key order:
/// every contact with a send of this run that waits, and every contact in
/// `due`, written to since the last tick.
pub(super) fn resend_keys(
    sends: &HashMap<SendRef, SendTrack>,
    due: &HashSet<AccountKey>,
) -> Vec<AccountKey> {
    let mut keys: Vec<AccountKey> = sends
        .values()
        .filter(|track| track.folded == Delivery::Waiting)
        .map(|track| track.account)
        .chain(due.iter().copied())
        .collect();
    keys.sort_unstable();
    keys.dedup();
    keys
}

/// A contact the tick sends again: its key, the inbox to write from, its
/// account and the card it issued itself, if the person pasted one.
type Due = (AccountKey, ReceiverId, AccountId, Option<ContactCard>);

/// A step of the tick: the copies of every contact of [`resend_keys`] go
/// out again, each to its target (see [`target_for`]). A contact whose resend
/// went through is no longer due.
pub(super) async fn resend_waiting(shared: &SharedState, handle: &Handle) {
    let Some(network) = connector::public_network() else {
        return;
    };
    let (waiting, node): (Vec<Due>, String) = {
        let state = shared.borrow();
        let Some(session) = state.session.as_ref() else {
            return;
        };
        let Some(rid) = session.rid else {
            return;
        };
        let waiting = resend_keys(&session.sends, &session.resend_due)
            .into_iter()
            .filter_map(|key| {
                let account = *session.accounts.get(&key)?;
                Some((key, rid, account, session.cards.get(&key).cloned()))
            })
            .collect();
        (waiting, session.node.clone())
    };
    for (key, rid, account, card) in waiting {
        // A contact with no target, or a resend that fails, leaves its
        // copies, and the contact due, for the next tick.
        let went = match target_for(handle, &account, card, &node).await {
            Ok(target) => resend(handle, rid, &account, &target, &network)
                .await
                .is_ok(),
            Err(_) => false,
        };
        if let Some(session) = shared.borrow_mut().session.as_mut() {
            resend_done(&mut session.resend_due, key, went);
        }
    }
}

/// A step of the tick: the state of every send that is not settled, read from
/// its copies; the UI hears of each change. "Sent" is not the end: a send is
/// read until each copy is acknowledged, failed or dropped. The read is
/// bounded: one state read per open copy per tick, and the library ends every
/// copy no contact confirms at its age limit, so a send leaves this step by
/// then and the set read does not grow with the length of the session.
pub(super) async fn follow_sends(shared: &SharedState, handle: &Handle) {
    let open: Vec<(SendRef, Vec<MessageId>, Delivery)> = {
        let state = shared.borrow();
        let Some(session) = state.session.as_ref() else {
            return;
        };
        session
            .sends
            .iter()
            .filter(|(_, track)| !track.settled)
            .map(|(send, track)| (*send, track.copies.clone(), track.folded))
            .collect()
    };
    for (send, copies, last) in open {
        let mut states = Vec::with_capacity(copies.len());
        for id in copies {
            states.push(match handle.outbox_state(id).await {
                Ok(state) => copy_of(state),
                Err(_) => Copy::Unread,
            });
        }
        let now = fold_copies(&states, last);
        let mut state = shared.borrow_mut();
        if let Some(track) = state
            .session
            .as_mut()
            .and_then(|session| session.sends.get_mut(&send))
        {
            track.folded = now;
            track.settled = settled(&states);
        }
        if now != last {
            state.emit(ChatEvent::Delivery { send, state: now });
        }
    }
}

#[cfg(test)]
mod tests;
