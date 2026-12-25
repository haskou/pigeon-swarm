// SPDX-License-Identifier: AGPL-3.0-only
//! The calls of the chat port that talk: a page of the history, up to where a
//! chat was shown, a send, the messages that were not sent, and the calls the
//! retries make on the library.
//!
//! Every contact is written to at the target the library makes of it at that
//! call (`target_of_contact`): the library knows which nodes lead to the
//! contact, also after a restart, and the client neither keeps a target nor
//! has a rule on nodes. The client builds no card itself.
//!
//! This file is the only one that calls `send`, `send_unsent`, `keep_text` and
//! `resend_queued`. `keep_text` takes the account of the contact; the other three
//! take a [`MessagingTarget`] made by [`target_for`].
//!
//! - The newest page of a chat comes with what the library says of its contact:
//!   the row of a contact can be on a page of the list that nobody read.
//! - The history is the one source of stored text. A row sits at the place
//!   the library gives it: the returned cursor of its page, plus its rank.
//! - The text of a message is in the profile before its send waits for
//!   anything ([`send`]): the library is asked to write it before the task of the
//!   send begins, and that write waits for no call that asks a node. So a quit, a
//!   lock or a crash loses no message that the person sent. Such a text is sent by
//!   a press only, never by the runtime.
//! - A text goes by one of two calls, and [`send_or_keep`] is the one place that
//!   picks it: with an open inbox it is sent; with none, for the own node was not
//!   reached since the start, it is kept in the history of the library, which sends
//!   it once the inbox is open. The client has no list of its own for it.
//! - A send holds the gate of the inbox loop from the send to the page read
//!   after it: the owner thread of the library runs one command at a time
//!   (and answers a read of the profile beside it), so a read of the inbox
//!   queued in between would hold the send's answer back by a whole receive
//!   window. The send waits at most for the one read of the inbox in flight;
//!   the loop reads again once the send let go.
//! - One send at a time, so the messages are stored in the order they were
//!   sent. A send takes what it needs of the session in its turn and not
//!   before: a contact deleted while the send waited gets nothing. The answer
//!   names the message by the lasting id the library gave it, never by its
//!   place, and a read that fails after the send never makes a stored message
//!   "not sent".
//! - A copy no node took waits in the outbox of the library; the retries send
//!   it again (`retry`). A send marks its contact for them before it is tried,
//!   so what an earlier run queued goes out also when the send fails.
//! - Text leaves the wiping buffer of the library as a `String` inside
//!   [`MessageText`]; the buffer is dropped at once. Nothing is logged.

use std::future::Future;
use std::time::SystemTime;

use pigeon_sdk::error::SdkError;
use pigeon_sdk::handle::{
    HistoryCursor, HistoryDirection, HistoryPage, HistoryPageSize, MAX_CONTACT_LIST_PAGE_SIZE,
    ToSendCursor, ToSendRow,
};
use pigeon_sdk::messenger::SendReport;
use pigeon_sdk::{
    AccountId, ContactListPageSize, Handle, HandleError, HistoryRowId, InboxOutcome,
    MessagingTarget, NodeRoles, OutgoingText, ReceiverId, ResendReport,
};
use tokio::sync::oneshot;

use super::super::connector;
use super::account::Account;
use super::calls::{Contact, roles_of, stored};
use super::delivery::states_of;
use super::inbox::Sources;
use super::list::{chat_contact, read_trust};
use super::mapping::{
    InboxError, NotDone, delete_unsent_fault, history_fault, inbox_error, not_kept, not_sent,
    outgoing_fault, send_fault, shown_fault, store_fault,
};
use super::retry::{Outbox, Page, Resent};
use super::session::{Sending, SharedState};
use super::thread::{Reply, spawn_answering};
use super::trust::trust_now;
use crate::port::chat::{
    AccountKey, DeleteUnsentFault, Delivery, Direction, HistoryFault, HistoryPosition,
    HistorySlice, Line, ListFault, MessageText, RowKey, SendFault, SendOutcome, ShownFault,
    StoreFault, Trust, UnsentText, UnsentTexts,
};

/// The page size of the history: the one of the settings file, checked by the
/// library when the backend started.
pub(super) fn page_size<A: Account>(shared: &SharedState<A>) -> HistoryPageSize {
    shared.borrow().library.history_page
}

/// The target of a call to the nodes of the contact `account`, as the library
/// makes it with `roles`, the node of this account. The library reads its store
/// only; no node is asked. A caller uses it for one call and drops it.
///
/// # Errors
/// The one of the library when it makes no target: the account is no contact,
/// or this device was removed.
pub(super) async fn target_for(
    handle: &Handle,
    account: &AccountId,
    roles: &NodeRoles,
) -> Result<MessagingTarget, HandleError> {
    handle.target_of_contact(account, roles).await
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
    let size = page_size(shared);
    let cursor = older.map(|place| HistoryCursor::new(place.value()));
    // Before the history: a message sent between the two reads is in both, under
    // one key, and never in none.
    let unsent = match older {
        None => Some(unsent_of(&handle, &account).await?),
        Some(_) => None,
    };
    let mut slice = read_page(shared, &handle, &account, cursor, size).await?;
    slice.unsent = unsent;
    tell_states(shared, &handle, key, &mut slice).await;
    if older.is_none() {
        slice.contact = Some(chat_contact(&handle, &account).await);
    }
    Ok(slice)
}

/// The messages to `account` that were not sent, from the profile. The library
/// gives strict UTF-8, so no text is lost here.
async fn unsent_of(handle: &Handle, account: &AccountId) -> Result<UnsentTexts, HistoryFault> {
    let read = handle
        .unsent_texts(account)
        .await
        .map_err(|error| history_fault(&error))?;
    let unreadable = read.unreadable();
    let texts = read
        .into_texts()
        .into_iter()
        .map(|unsent| {
            let row = key_of_row(unsent.history_row());
            let text = String::from_utf8_lossy(unsent.text()).into_owned();
            UnsentText {
                row,
                text: MessageText::new(text),
            }
        })
        .collect();
    Ok(UnsentTexts { texts, unreadable })
}

/// Follows the newest message of the chat with `key`, an own one of the list
/// of chats: that list gives its state but not its lasting id. Gives the state
/// it is followed from. A read that fails follows nothing, and the next read of
/// the list tries again.
pub(super) async fn follow_newest(
    shared: &SharedState,
    handle: &Handle,
    key: AccountKey,
) -> Option<Delivery> {
    let account = shared
        .borrow()
        .session
        .as_ref()
        .and_then(|session| session.accounts.get(&key).copied())?;
    let one = HistoryPageSize::new(1).ok()?;
    let mut slice = read_page(shared, handle, &account, None, one).await.ok()?;
    tell_states(shared, handle, key, &mut slice).await;
    let told = slice.lines.last()?.delivery?;
    Some(told.state)
}

/// Gives each own message of `slice`, a page of `key`, its delivery state, and
/// marks the one of the send that runs. The trust in the contact is read with
/// them, and also for a page that holds no own message.
async fn tell_states(
    shared: &SharedState,
    handle: &Handle,
    key: AccountKey,
    slice: &mut HistorySlice,
) {
    let own: Vec<RowKey> = slice
        .lines
        .iter()
        .filter(|line| line.direction == Direction::Sent)
        .map(|line| line.row)
        .collect();
    if own.is_empty() {
        trust_now(shared, handle, key).await;
        return;
    }
    let states = states_of(shared, handle, key, &own).await;
    let sending = shared
        .borrow()
        .session
        .as_ref()
        .and_then(|session| session.sending);
    for line in &mut slice.lines {
        line.delivery = states.get(&line.row).copied();
        line.sending = sending.is_some_and(|sending| is_of(sending, key, line));
    }
}

/// Whether `line`, a message of the chat with `key`, is the one of the send
/// `sending`: an own message stored after the send began. One send runs at a time.
pub(super) fn is_of(sending: Sending, key: AccountKey, line: &Line) -> bool {
    sending.with == key
        && line.direction == Direction::Sent
        && sending.after.is_none_or(|after| line.at > after)
}

/// The page of `account` that ends before `cursor`. A history that became
/// shorter than the cursor is read from its newest page, marked reset.
async fn read_page(
    shared: &SharedState,
    handle: &Handle,
    account: &AccountId,
    cursor: Option<HistoryCursor>,
    size: HistoryPageSize,
) -> Result<HistorySlice, HistoryFault> {
    match handle.history_page(account, cursor, size).await {
        Ok(page) => Ok(slice_of(shared, page, false)),
        Err(HandleError::HistoryCursorOutOfRange) => handle
            .history_page(account, None, size)
            .await
            .map(|page| slice_of(shared, page, true))
            .map_err(|error| history_fault(&error)),
        Err(error) => Err(history_fault(&error)),
    }
}

/// The key the UI is given for the history row `id`.
const fn key_of_row(id: HistoryRowId) -> RowKey {
    RowKey::new(*id.as_bytes())
}

/// The history row that the UI was given `row` for.
const fn id_of_row(row: RowKey) -> HistoryRowId {
    HistoryRowId::from_bytes(*row.bytes())
}

/// The lines of `page`, oldest first, each at its place, with no delivery
/// state yet. A row whose text is not UTF-8 (the envelope rule of the library
/// makes that impossible) keeps its place and shows nothing.
///
/// The session keeps where the library says each message is, for
/// [`mark_shown`]: only a place of the library can name one.
fn slice_of(shared: &SharedState, page: HistoryPage, reset: bool) -> HistorySlice {
    let (messages, next) = page.into_parts();
    if let Some(session) = shared.borrow_mut().session.as_mut() {
        let named = messages
            .iter()
            .map(|message| (key_of_row(message.id()), message.place()));
        session.places.extend(named);
    }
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
            let row = key_of_row(message.id());
            let time_ms = message.time_ms();
            let bytes = message.into_text();
            let text = std::str::from_utf8(&bytes).ok()?.to_owned();
            Some(Line {
                at: HistoryPosition::new(place),
                row,
                direction,
                time_ms,
                text: MessageText::new(text),
                delivery: None,
                sending: false,
            })
        })
        .collect();
    HistorySlice {
        lines,
        reset,
        contact: None,
        unsent: None,
    }
}

/// The port call `mark_shown`. The library writes the place to the profile; no
/// node is asked.
pub(super) async fn mark_shown(
    shared: &SharedState,
    key: AccountKey,
    row: RowKey,
) -> Result<(), ShownFault> {
    let (handle, account, place) = {
        let state = shared.borrow();
        let session = state.session.as_ref().ok_or(ShownFault::Unclassified)?;
        let account = session.accounts.get(&key).ok_or(ShownFault::Unclassified)?;
        let place = session.places.get(&row).ok_or(ShownFault::UnknownMessage)?;
        (session.handle.clone(), *account, *place)
    };
    handle
        .mark_conversation_read(&account, place)
        .await
        .map_err(|error| shown_fault(&error))
}

/// What the calls for a text to a contact need, copied out of the session.
pub(super) struct Talk<A: Account> {
    /// The open account.
    pub(super) handle: A,
    /// The account of the contact.
    pub(super) account: AccountId,
    /// The node of this account.
    node: String,
}

/// What the calls for a text to `key` need, or why it cannot go: `key` is no
/// contact any more, for one. Only the account of a removed device has no node.
fn talk_of<A: Account>(shared: &SharedState<A>, key: AccountKey) -> Result<Talk<A>, SendFault> {
    let state = shared.borrow();
    let session = state.session.as_ref().ok_or(SendFault::Closed)?;
    Ok(Talk {
        handle: session.handle.clone(),
        node: session.node.clone().ok_or(SendFault::DeviceRemoved)?,
        account: *session.accounts.get(&key).ok_or(SendFault::Unclassified)?,
    })
}

/// The inbox that is open now, or why none is.
fn inbox_of<A: Account>(shared: &SharedState<A>) -> Result<A::Inbox, SendFault> {
    let state = shared.borrow();
    state.session.as_ref().ok_or(SendFault::Closed)?.inbox()
}

/// The inbox once the open that runs has ended, when it gave one.
async fn inbox_after_the_open<A: Account>(shared: &SharedState<A>) -> Option<A::Inbox> {
    let opening = {
        let state = shared.borrow();
        std::rc::Rc::clone(&state.session.as_ref()?.opening)
    };
    let _ended = opening.lock().await;
    inbox_of(shared).ok()
}

/// Runs `step`, the calls of one send to `key`, in its turn ([`one_send`]),
/// with what the session holds for `key` by then. A deletion of the contact
/// takes a turn too: a send behind it finds no contact and runs nothing.
pub(super) async fn send_in_turn<A: Account, T>(
    shared: &SharedState<A>,
    key: AccountKey,
    step: impl AsyncFnOnce(Talk<A>) -> Result<T, SendFault>,
) -> Result<T, SendFault> {
    let (lock, gate) = {
        let state = shared.borrow();
        let session = state.session.as_ref().ok_or(SendFault::Closed)?;
        (
            std::rc::Rc::clone(&session.send_lock),
            std::rc::Rc::clone(&session.loop_gate),
        )
    };
    one_send(&lock, &gate, async {
        let talk = talk_of(shared, key)?;
        step(talk).await
    })
    .await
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

/// Runs `send` for a text to `key`, in its turn, with the inbox that is open. With
/// none it runs nothing, and the answer is why none is open.
pub(super) async fn send_from_the_inbox<A: Account, T>(
    shared: &SharedState<A>,
    key: AccountKey,
    send: impl AsyncFnOnce(&Talk<A>, A::Inbox) -> Result<T, NotDone>,
) -> Result<T, SendFault> {
    send_in_turn(shared, key, async |talk| {
        let rid = inbox_of(shared)?;
        send(&talk, rid).await.map_err(NotDone::fault)
    })
    .await
}

/// Sends a text to `key` or keeps it, in its turn: the one place that picks the
/// call.
///
/// - With an open inbox `send` runs, else `keep`.
/// - The library refuses `keep` when an inbox is open: then the open that runs is
///   waited for, and `send` runs.
/// - It refuses `send` when the inbox is gone: then `keep` runs.
/// - Any other end of one call is the end: the text can be stored or on its way.
///
/// Each call runs once at most, so a library that names the other call for ever
/// ends as a text that was not sent.
pub(super) async fn send_or_keep<A: Account, T>(
    shared: &SharedState<A>,
    key: AccountKey,
    send: impl AsyncFnOnce(&Talk<A>, A::Inbox) -> Result<T, NotDone>,
    keep: impl AsyncFnOnce(&Talk<A>) -> Result<T, NotDone>,
) -> Result<T, SendFault> {
    send_in_turn(shared, key, async |talk| {
        let done = if let Ok(rid) = inbox_of(shared) {
            match send(&talk, rid).await {
                Err(NotDone::OtherCall) => keep(&talk).await,
                done => done,
            }
        } else {
            match keep(&talk).await {
                Err(NotDone::OtherCall) => match inbox_after_the_open(shared).await {
                    Some(rid) => send(&talk, rid).await,
                    None => Err(NotDone::OtherCall),
                },
                done => done,
            }
        };
        done.map_err(NotDone::fault)
    })
    .await
}

/// A text that the person sends.
pub(super) struct Typed {
    /// The contact it goes to.
    pub(super) key: AccountKey,
    /// The text.
    pub(super) text: MessageText,
    /// The message that was not sent and that this text replaces.
    pub(super) replaces: Option<RowKey>,
}

/// A text that is in the profile, and where the answer of its send comes.
pub(super) struct Stored {
    /// Its key.
    pub(super) row: RowKey,
    /// The answer of the send.
    pub(super) sent: oneshot::Receiver<Result<SendOutcome, SendFault>>,
}

/// The port call `send`: the library is asked to write the text now, and a task
/// of its own waits for that and answers `reply`, and only then runs `then`, the
/// send of the text with the key it is given. What waits for a turn or for a node
/// comes after the text is in the profile.
pub(super) fn send<A: Account, F>(
    shared: &SharedState<A>,
    typed: Typed,
    reply: Reply<Result<Stored, StoreFault>>,
    then: impl FnOnce(SharedState<A>, RowKey) -> F + 'static,
) where
    F: Future<Output = Result<SendOutcome, SendFault>> + 'static,
{
    let storing = store(shared, typed);
    let (sent_to, sent) = oneshot::channel();
    spawn_answering(shared, sent_to, |state, answer| async move {
        let row = match storing.await {
            Ok(row) => row,
            Err(fault) => {
                let _ = reply.send(Err(fault));
                return;
            }
        };
        let _ = reply.send(Ok(Stored { row, sent }));
        answer.send(then(state, row).await);
    });
}

/// Asks the library to write `typed` to the profile; the future waits for the
/// answer.
fn store<A: Account>(
    shared: &SharedState<A>,
    typed: Typed,
) -> impl Future<Output = Result<RowKey, StoreFault>> + 'static + use<A> {
    let asked = ask_to_store(shared, typed);
    async move {
        let stored = asked?.await;
        stored.map(key_of_row).map_err(|error| store_fault(&error))
    }
}

/// The call of the library that writes `typed`, made already.
fn ask_to_store<A: Account>(
    shared: &SharedState<A>,
    typed: Typed,
) -> Result<impl Future<Output = Result<HistoryRowId, HandleError>> + 'static + use<A>, StoreFault>
{
    let refused = StoreFault::Refused;
    let Typed {
        key,
        text,
        replaces,
    } = typed;
    let network = connector::public_network().ok_or(refused(SendFault::Unclassified))?;
    let outgoing = OutgoingText::new(text.as_text().as_bytes().to_vec())
        .map_err(|error| refused(outgoing_fault(error)))?;
    drop(text);
    let state = shared.borrow();
    let session = state.session.as_ref().ok_or(refused(SendFault::Closed))?;
    let account = session
        .accounts
        .get(&key)
        .ok_or(refused(SendFault::Unclassified))?;
    let replaces = replaces.map(id_of_row);
    Ok(session
        .handle
        .store_unsent(account, &network, outgoing, replaces))
}

/// The port call `send_unsent`, and what comes after [`send`] stored a text: it is
/// sent, or kept until the inbox is open ([`send_or_keep`]).
pub(super) async fn send_unsent(
    shared: &SharedState,
    key: AccountKey,
    row: RowKey,
) -> Result<SendOutcome, SendFault> {
    let send = async |talk: &Talk<Handle>, rid| {
        send_held(shared, key, talk, async |target| {
            let send = talk.handle.send_unsent(rid, target, id_of_row(row));
            send.await
        })
        .await
    };
    let keep = async |talk: &Talk<Handle>| {
        let call = talk.handle.keep_text(&talk.account, id_of_row(row));
        let kept = marked(shared, key, talk, call).await;
        let kept = kept.map_err(|error| not_kept(&error))?;
        let row = key_of_row(kept.history_row());
        Ok(outcome(shared, key, talk, row, false).await)
    };
    send_or_keep(shared, key, send, keep).await
}

/// The port call `send_again`. Its text is a message of the history already, so
/// without an open inbox nothing is kept: a second copy would stand beside it.
pub(super) async fn send_again(
    shared: &SharedState,
    key: AccountKey,
    text: MessageText,
) -> Result<SendOutcome, SendFault> {
    let network = connector::public_network().ok_or(SendFault::Unclassified)?;
    let outgoing = OutgoingText::new(text.as_text().as_bytes().to_vec()).map_err(outgoing_fault)?;
    drop(text);
    send_from_the_inbox(shared, key, async |talk, rid| {
        send_held(shared, key, talk, async |target| {
            let send = talk.handle.send(rid, target, &network, outgoing);
            send.await
        })
        .await
    })
    .await
}

/// The port call `delete_unsent`.
pub(super) async fn delete_unsent(
    shared: &SharedState,
    row: RowKey,
) -> Result<(), DeleteUnsentFault> {
    let handle = stored(shared).ok_or(DeleteUnsentFault::Failed)?;
    let deleted = handle.delete_unsent(id_of_row(row)).await;
    deleted.map_err(|error| delete_unsent_fault(&error))
}

/// The calls of a send to `key`, under the send lock and the gate of the inbox
/// loop: `call` is the send itself, to the target it is given.
async fn send_held(
    shared: &SharedState,
    key: AccountKey,
    talk: &Talk<Handle>,
    call: impl AsyncFnOnce(&MessagingTarget) -> Result<SendReport, HandleError>,
) -> Result<SendOutcome, NotDone> {
    let roles = roles_of(&talk.node).ok_or(SendFault::Unclassified)?;
    let target = target_for(&talk.handle, &talk.account, &roles)
        .await
        .map_err(|error| send_fault(&error))?;
    if let Some(session) = shared.borrow_mut().session.as_mut() {
        session.due.mark(talk.account);
    }
    let sent = marked(shared, key, talk, call(&target)).await;
    let report = sent.map_err(|error| not_sent(&error))?;
    let row = stored_as(
        report.history_row().map(key_of_row),
        !report.copies().is_empty(),
    )?;
    Ok(outcome(shared, key, talk, row, report.identity_changed()).await)
}

/// Runs `call`, which stores a message to `key`, while the pages mark its message
/// as the one being sent.
async fn marked<T>(
    shared: &SharedState,
    key: AccountKey,
    talk: &Talk<Handle>,
    call: impl Future<Output = T>,
) -> T {
    let sending = place_of_send(shared, key, talk).await;
    set_sending(shared, sending);
    let answer = call.await;
    // It ended, whatever it came to: no message is being sent now.
    set_sending(shared, None);
    answer
}

/// The answer of a call that stored the message `row` to `key`, with the newest
/// page. The message is stored: a read that fails here never turns it into one
/// not sent. The shell reads the page again when it is missing.
async fn outcome(
    shared: &SharedState,
    key: AccountKey,
    talk: &Talk<Handle>,
    row: RowKey,
    warned: bool,
) -> SendOutcome {
    let size = page_size(shared);
    let mut slice = read_page(shared, &talk.handle, &talk.account, None, size)
        .await
        .unwrap_or_default();
    tell_states(shared, &talk.handle, key, &mut slice).await;
    if !slice.lines.iter().any(|line| line.row == row) {
        states_of(shared, &talk.handle, key, &[row]).await;
    }
    SendOutcome { row, warned, slice }
}

/// Where the message of the send of `talk` to `key` goes: after the newest one of
/// the chat. `None` when the history cannot be read, and then no page marks it.
async fn place_of_send(
    shared: &SharedState,
    key: AccountKey,
    talk: &Talk<Handle>,
) -> Option<Sending> {
    let one = HistoryPageSize::new(1).ok()?;
    let newest = read_page(shared, &talk.handle, &talk.account, None, one)
        .await
        .ok()?;
    Some(Sending {
        with: key,
        after: newest.lines.last().map(|line| line.at),
    })
}

/// Keeps `sending` as the send that runs now, or that none does.
fn set_sending(shared: &SharedState, sending: Option<Sending>) {
    if let Some(session) = shared.borrow_mut().session.as_mut() {
        session.sending = sending;
    }
}

/// The message a send stored, from the `row` of its report and whether it
/// queued any `copies`. The text is stored with the first copy: with no copy
/// nothing was stored and nothing went out. Copies without a row, which the
/// library does not give for a text, may have gone out.
pub(super) const fn stored_as(row: Option<RowKey>, copies: bool) -> Result<RowKey, SendFault> {
    match (row, copies) {
        (Some(row), true) => Ok(row),
        (None, true) => Err(SendFault::NotSaved),
        (_, false) => Err(SendFault::NotSent),
    }
}

impl Outbox for Handle {
    type Cursor = ToSendCursor;

    async fn to_send(
        &self,
        cursor: Option<ToSendCursor>,
    ) -> Result<Page<ToSendCursor>, HandleError> {
        let size = ContactListPageSize::new(MAX_CONTACT_LIST_PAGE_SIZE).unwrap_or_default();
        let page = self.contacts_to_send(cursor, size).await?;
        let accounts = page.rows().iter().map(ToSendRow::account_id).collect();
        Ok((accounts, page.next_cursor()))
    }

    fn poll(
        &self,
        inbox: ReceiverId,
    ) -> impl Future<Output = Result<Option<InboxOutcome>, HandleError>> {
        Self::poll(self, inbox)
    }

    async fn sources(&self, inbox: ReceiverId) -> Result<Sources, HandleError> {
        let reads = self.inbox_reads(inbox).await?;
        Ok(Sources {
            mailbox: reads.mailbox().clone(),
            first_messages: reads.intro_queue().clone(),
        })
    }

    fn trust(&self, contact: &AccountId) -> impl Future<Output = Result<Trust, ListFault>> {
        read_trust(self, contact)
    }

    async fn resend(&self, inbox: ReceiverId, contact: Contact) -> Resent {
        let Contact { account, node } = contact;
        let (Some(network), Some(roles)) = (connector::public_network(), roles_of(&node)) else {
            return Resent::Refused;
        };
        let report = match target_for(self, &account, &roles).await {
            Ok(target) => self.resend_queued(inbox, &account, &target, &network).await,
            Err(error) => Err(error),
        };
        match report {
            Ok(report) => resent(&report),
            Err(error) => not_resent(&error),
        }
    }
}

/// What the report of a resend says.
fn resent(report: &ResendReport) -> Resent {
    resent_of(
        report.waiting_for_inbox(),
        report.nothing_left(),
        report.next_attempt(),
    )
}

/// What a resend came to that left `for_inbox` copies alone until the inbox is
/// read, with `nothing_left` and the time `next` of its report.
const fn resent_of(for_inbox: usize, nothing_left: bool, next: Option<SystemTime>) -> Resent {
    if for_inbox > 0 {
        Resent::InboxFirst(next)
    } else if nothing_left {
        Resent::Nothing
    } else {
        Resent::Left(next)
    }
}

/// What the error of a resend says.
pub(super) const fn not_resent(error: &HandleError) -> Resent {
    match error {
        HandleError::Sdk(SdkError::ProfileNotAContact | SdkError::UnknownContact) => Resent::Gone,
        _ => match inbox_error(error) {
            InboxError::Unreachable | InboxError::Busy | InboxError::Closed => Resent::Later,
            InboxError::DeviceRemoved => Resent::DeviceRemoved,
            InboxError::Idle | InboxError::Other => Resent::Refused,
        },
    }
}

#[cfg(test)]
mod tests;
