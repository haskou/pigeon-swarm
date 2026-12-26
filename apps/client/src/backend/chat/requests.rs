// SPDX-License-Identifier: AGPL-3.0-only
//! The calls of the chat port on the message requests: the list, the texts of
//! one, the accept, the deletion of one or of many, and the setting that refuses
//! strangers.
//!
//! The account library decides who is a stranger, how many requests are kept
//! and what an accept moves. This module turns its rows into the rows of the
//! client and keeps the account behind each key. An accept and a deletion take
//! the send lock and the gate of the inbox loop, as a send does.
//!
//! The library refuses an account whose keys are marked as changed. The trust
//! is read again right before the accept ([`accept_checked`]) all the same, so
//! what the list showed is not trusted and nothing is asked of a node for such
//! an account. The library acts on an account, so the store is read before an
//! accept and a deletion too: a newer request that the person never saw is left
//! alone.
//!
//! A text of a request is text of a stranger: it goes to the UI and nowhere
//! else.

mod names;

use std::rc::Rc;

use pigeon_sdk::error::{DeleteRequestError, SdkError, TrustError};
use pigeon_sdk::handle::MAX_MESSAGE_REQUEST_PAGE_SIZE;
use pigeon_sdk::linking_code::CheckCode;
use pigeon_sdk::{
    AccountId, ContactTrustState, Handle, HandleError, MessageRequestCursor, MessageRequestName,
    MessageRequestPageSize, MessageRequestRow, MessageRequestText, NetworkId, NodeRoles,
    ReceiverId,
};
use tokio::sync::Mutex;

use super::super::connector;
use super::alike;
use super::calls::{fetch_once, fetch_profile, of_the_open_account, reserved, roles_of, stored};
use super::inbox::text_of;
use super::list::{Pages, walk_from_start};
use super::mapping::{list_fault, send_fault, trust_read};
use super::reserved::Reserved;
use super::session::{SharedState, key_of, number_of};
use super::talk::{one_send, target_for};
use super::thread::Answer;
use crate::port::chat::{
    AcceptFault, Accepted, AccountKey, ChatEvent, ContactName, ListFault, RequestDeleteFault,
    RequestKey, RequestLine, RequestList, RequestSet, RequestText, RequestTexts, RequestTrust,
    RequestsDeleted, SendFault, StrangersFault, TextsFault, signed_name,
};
pub(super) use names::RequestNames;
use names::Unlisted;

/// A request read from the library.
struct Read {
    /// Its account.
    account: AccountId,
    /// What the library calls it.
    name: MessageRequestName,
    /// The row the client shows.
    line: RequestLine,
}

/// The port call `requests`: every page of the list.
pub(super) async fn requests(shared: &SharedState) -> Result<RequestList, ListFault> {
    of_the_open_account(shared, ListFault::Closed, async |handle| {
        read_requests(shared, &handle).await
    })
    .await
}

/// Every page of the list, whose names and accounts the session keeps then.
async fn read_requests(shared: &SharedState, handle: &Handle) -> Result<RequestList, ListFault> {
    let reserved = reserved(shared).ok_or(ListFault::Closed)?;
    let read = held(handle, &reserved).await?;
    alike::requests_are(
        shared,
        read.rows
            .iter()
            .map(|one| (one.account, one.line.name.clone())),
    );
    let accounts = read
        .rows
        .iter()
        .map(|one| (one.line.account, one.account))
        .collect();
    let (names, rows): (Vec<_>, Vec<_>) = read
        .rows
        .into_iter()
        .map(|one| ((one.line.key(), one.name), one.line))
        .unzip();
    let mut list = RequestList {
        rows,
        unreadable: read.unreadable,
        deletable: Vec::new(),
    };
    if let Some(session) = shared.borrow_mut().session.as_mut() {
        session.requests = accounts;
        list.deletable = session.request_names.keep(names, read.deletable);
    }
    Ok(list)
}

/// Every request the store holds.
struct AllHeld {
    /// Those with a row.
    rows: Vec<Read>,
    /// How many have none.
    unreadable: usize,
    /// What the library calls those of them that a deletion can be asked for.
    deletable: Vec<MessageRequestName>,
}

/// Every request the store holds, from the first page to the last.
async fn held(handle: &Handle, reserved: &Reserved) -> Result<AllHeld, ListFault> {
    let size = MessageRequestPageSize::new(MAX_MESSAGE_REQUEST_PAGE_SIZE)
        .map_err(|_| ListFault::Unclassified)?;
    let mut unlisted = Unlisted::default();
    let read = walk_from_start(usize::MAX, async |cursor| {
        page_of(handle, reserved, cursor, size, &mut unlisted).await
    })
    .await?;
    Ok(AllHeld {
        rows: read.rows,
        unreadable: read.unreadable + read.left_out,
        deletable: unlisted.into_names(),
    })
}

/// Whether the store holds a newer request of the account of `asked`.
async fn replaced(
    handle: &Handle,
    reserved: &Reserved,
    asked: RequestKey,
) -> Result<bool, ListFault> {
    let read = held(handle, reserved).await?;
    Ok(is_replaced(read.rows.iter().map(|one| &one.line), asked))
}

/// Whether one of `lines` is another request of the account of `asked`. With no
/// request of that account the answer is no: the library says what became of it.
fn is_replaced<'a>(mut lines: impl Iterator<Item = &'a RequestLine>, asked: RequestKey) -> bool {
    lines.any(|line| line.account == asked.account && line.key() != asked)
}

/// The page of the library at `cursor`, as rows of the client. `unlisted` gets
/// the names of the requests that have none.
async fn page_of(
    handle: &Handle,
    reserved: &Reserved,
    cursor: Option<MessageRequestCursor>,
    size: MessageRequestPageSize,
    unlisted: &mut Unlisted<MessageRequestName>,
) -> Result<Pages<MessageRequestCursor, Read>, ListFault> {
    let page = handle
        .message_requests(cursor, size)
        .await
        .map_err(|error| list_fault(&error))?;
    let (unreadable, left_out) = (page.unreadable(), page.left_out());
    unlisted.add(
        cursor.is_none(),
        page.left_out_names(),
        page.unreadable_names(),
    );
    let next = page.next_cursor();
    Ok(Pages {
        rows: page
            .into_rows()
            .iter()
            .map(|row| read_of(row, reserved))
            .collect(),
        unreadable,
        left_out,
        next,
    })
}

/// The row of the client for a request of the library.
fn read_of(row: &MessageRequestRow, reserved: &Reserved) -> Read {
    let account = row.account_id();
    let line = RequestLine {
        account: key_of(&account),
        number: number_of(&account),
        name: name_of(row.display_name(), &account, reserved),
        first_seen_ms: milliseconds(row.first_seen()),
        trust: listed_trust(row.trust()),
    };
    Read {
        account,
        name: row.request_name(),
        line,
    }
}

/// The name of a request, or `None` for one that is not shown ([`signed_name`]).
fn name_of(name: Option<&str>, by: &AccountId, reserved: &Reserved) -> Option<ContactName> {
    name.and_then(|name| signed_name(name, |text| reserved.chosen(text, &CheckCode::of(by))))
}

/// The instant `seconds` after 1970 in milliseconds.
const fn milliseconds(seconds: u64) -> u64 {
    seconds.saturating_mul(1000)
}

/// The trust a row of the list shows.
const fn listed_trust(state: ContactTrustState) -> RequestTrust {
    match state {
        ContactTrustState::Verified => RequestTrust::Compared,
        ContactTrustState::NotVerified => RequestTrust::NotCompared,
        ContactTrustState::KeysChanged => RequestTrust::KeysChanged,
    }
}

/// The port call `request_texts`.
pub(super) async fn texts(
    shared: &SharedState,
    asked: RequestKey,
) -> Result<RequestTexts, TextsFault> {
    let request = request_of(shared, asked.account).map_err(|missing| match missing {
        Missing::Session => TextsFault::Closed,
        Missing::Request => TextsFault::Gone,
    })?;
    held_texts(&request.handle, &request.account)
        .await
        .map_err(|error| texts_fault(&error))
}

/// The texts the library holds of the request of `account`.
async fn held_texts(handle: &Handle, account: &AccountId) -> Result<RequestTexts, HandleError> {
    let held = handle.message_request_texts(account).await?;
    let not_kept = held.text_not_kept();
    Ok(texts_of(held.texts(), not_kept))
}

/// The texts of the client for `held`. The library keeps only UTF-8; a text
/// that is none is said to be one that was not kept, and never left out in
/// silence.
fn texts_of(held: &[MessageRequestText], not_kept: bool) -> RequestTexts {
    let texts: Vec<RequestText> = held
        .iter()
        .filter_map(|one| {
            Some(RequestText {
                time_ms: one.time_ms(),
                text: text_of(one.text())?,
            })
        })
        .collect();
    RequestTexts {
        not_kept: not_kept || texts.len() < held.len(),
        texts,
    }
}

/// The port call `refuses_strangers`.
pub(super) async fn refuses_strangers(shared: &SharedState) -> Result<bool, StrangersFault> {
    let handle = stored(shared).ok_or(StrangersFault::Closed)?;
    handle
        .refuses_strangers()
        .await
        .map_err(|error| strangers_fault(&error))
}

/// The port call `set_refuse_strangers`.
pub(super) async fn set_refuse_strangers(
    shared: &SharedState,
    on: bool,
) -> Result<(), StrangersFault> {
    let handle = stored(shared).ok_or(StrangersFault::Closed)?;
    handle
        .set_refuse_strangers(on)
        .await
        .map_err(|error| strangers_fault(&error))
}

/// What a call on one request needs, copied out of the session.
struct Request {
    /// The open account.
    handle: Handle,
    /// The reserved names of the open account.
    reserved: Reserved,
    /// The account that wrote.
    account: AccountId,
    /// The node of the own account; `None` for an account that is read only.
    node: Option<String>,
    /// The inbox, or why none is open.
    rid: Result<ReceiverId, SendFault>,
    /// One send at a time.
    lock: Rc<Mutex<()>>,
    /// The gate of the inbox loop.
    gate: Rc<Mutex<()>>,
}

/// Why a call on one request has nothing to work with.
enum Missing {
    /// The runtime holds no open account.
    Session,
    /// The list read last holds no such request.
    Request,
}

/// What the call on the request `key` needs.
fn request_of(shared: &SharedState, key: AccountKey) -> Result<Request, Missing> {
    let state = shared.borrow();
    let session = state.session.as_ref().ok_or(Missing::Session)?;
    let account = *session.requests.get(&key).ok_or(Missing::Request)?;
    Ok(Request {
        handle: session.handle.clone(),
        reserved: session.reserved.clone(),
        account,
        node: session.node.clone(),
        rid: session.inbox(),
        lock: Rc::clone(&session.send_lock),
        gate: Rc::clone(&session.loop_gate),
    })
}

/// The port call `accept_request`. The answer waits for the accept only. Then
/// the profile of the new contact is fetched, for the name it chose, and the UI
/// is told to read the list again: until then the list shows its account
/// number, as the request did.
pub(super) async fn accept(
    shared: &SharedState,
    asked: RequestKey,
    answer: Answer<Result<Accepted, AcceptFault>>,
) {
    let done = accept_one(shared, asked).await;
    let handle = stored(shared).filter(|_| done.is_ok());
    answer.send(done);
    if let Some(handle) = handle {
        let ran = fetch_once(shared, asked.account, async |contact| {
            fetch_profile(&handle, contact).await;
        });
        if ran.await {
            shared.borrow().emit(ChatEvent::ContactsChanged);
        }
    }
}

/// The accept of the request `asked`, in its turn.
async fn accept_one(shared: &SharedState, asked: RequestKey) -> Result<Accepted, AcceptFault> {
    let key = asked.account;
    let request = request_of(shared, key).map_err(|missing| match missing {
        Missing::Session => AcceptFault::Closed,
        Missing::Request => AcceptFault::Gone,
    })?;
    let roles = accept_roles(request.node.as_deref())?;
    let rid = request.rid.map_err(folded)?;
    let network = connector::public_network().ok_or(AcceptFault::Unclassified)?;
    let step = accept_held(&request, asked, rid, &network, roles);
    let done = one_send(&request.lock, &request.gate, step).await;
    if let Some(session) = shared.borrow_mut().session.as_mut() {
        // An accept that no node took left its copy in the outbox: the retries
        // look for it there.
        session.due.heard(None);
        if done.is_ok() {
            session.accepted(key, request.account);
        }
    }
    done
}

/// The roles an accept asks `node` in. Only the account of a removed device has
/// no node: it accepts nothing.
fn accept_roles(node: Option<&str>) -> Result<NodeRoles, AcceptFault> {
    let node = node.ok_or(AcceptFault::DeviceRemoved)?;
    roles_of(node).ok_or(AcceptFault::Unclassified)
}

/// The calls of the accept of `request`, under the send lock and the gate of
/// the inbox loop.
async fn accept_held(
    request: &Request,
    asked: RequestKey,
    rid: ReceiverId,
    network: &NetworkId,
    roles: NodeRoles,
) -> Result<Accepted, AcceptFault> {
    let (handle, account) = (&request.handle, &request.account);
    accept_checked(
        async || {
            target_for(handle, account, &roles)
                .await
                .map_err(|error| folded(send_fault(&error)))
        },
        async || {
            replaced(handle, &request.reserved, asked)
                .await
                .map_err(|fault| match fault {
                    ListFault::Closed => AcceptFault::Closed,
                    ListFault::Changed | ListFault::Store | ListFault::Unclassified => {
                        AcceptFault::Unclassified
                    }
                })
        },
        async || {
            handle
                .contact_trust(account)
                .await
                .map(|read| RequestTrust::of(trust_read(read)))
                .map_err(|error| accept_fault(&error))
        },
        async |target| {
            // Read under the same hold as the accept: these are the texts that
            // it moves.
            let held = held_texts(handle, account)
                .await
                .map_err(|error| accept_fault(&error))?;
            let report = handle
                .accept(rid, &target, network)
                .await
                .map_err(|error| accept_fault(&error))?;
            Ok(Accepted {
                no_reply: report.reply().is_err(),
                removed: report.request_texts_deleted(),
                texts: held.texts.len(),
                not_kept: held.not_kept,
            })
        },
    )
    .await
}

/// The order of an accept: the target, then whether a newer request took the
/// place of this one, then the trust as it is now, then the accept. A newer
/// request and keys marked as changed stop it before the accept.
async fn accept_checked<T>(
    target: impl AsyncFnOnce() -> Result<T, AcceptFault>,
    replaced: impl AsyncFnOnce() -> Result<bool, AcceptFault>,
    trust: impl AsyncFnOnce() -> Result<RequestTrust, AcceptFault>,
    accept: impl AsyncFnOnce(T) -> Result<Accepted, AcceptFault>,
) -> Result<Accepted, AcceptFault> {
    let target = target().await?;
    if replaced().await? {
        return Err(AcceptFault::Gone);
    }
    match trust().await? {
        RequestTrust::KeysChanged => Err(AcceptFault::KeysChanged),
        RequestTrust::Compared | RequestTrust::NotCompared => accept(target).await,
    }
}

/// The port call `delete_request`.
pub(super) async fn delete(
    shared: &SharedState,
    asked: RequestKey,
) -> Result<(), RequestDeleteFault> {
    let key = asked.account;
    let request = request_of(shared, key).map_err(|missing| match missing {
        Missing::Session => RequestDeleteFault::Closed,
        Missing::Request => RequestDeleteFault::NotARequest,
    })?;
    let handle = &request.handle;
    let step = delete_checked(
        async || {
            replaced(handle, &request.reserved, asked)
                .await
                .map_err(|fault| match fault {
                    ListFault::Closed => RequestDeleteFault::Closed,
                    ListFault::Store => RequestDeleteFault::Store,
                    ListFault::Changed | ListFault::Unclassified => {
                        RequestDeleteFault::Unclassified
                    }
                })
        },
        async || {
            handle
                .delete_message_request(&request.account)
                .await
                .map_err(|error| delete_fault(&error))
        },
    );
    one_send(&request.lock, &request.gate, step).await?;
    if let Some(session) = shared.borrow_mut().session.as_mut() {
        session.requests.remove(&key);
    }
    Ok(())
}

/// The order of a deletion: whether a newer request took the place of this one,
/// then the deletion.
async fn delete_checked(
    replaced: impl AsyncFnOnce() -> Result<bool, RequestDeleteFault>,
    delete: impl AsyncFnOnce() -> Result<(), RequestDeleteFault>,
) -> Result<(), RequestDeleteFault> {
    if replaced().await? {
        return Err(RequestDeleteFault::NotARequest);
    }
    delete().await
}

/// The port call `delete_requests`: hands the names behind `asked` to the
/// library, which compares when each request was first seen inside its own
/// transaction. No list is read before it.
pub(super) async fn delete_many(
    shared: &SharedState,
    asked: RequestSet,
) -> Result<RequestsDeleted, RequestDeleteFault> {
    let (handle, named, lock, gate) = {
        let mut state = shared.borrow_mut();
        let session = state.session.as_mut().ok_or(RequestDeleteFault::Closed)?;
        (
            session.handle.clone(),
            session.request_names.take(&asked),
            Rc::clone(&session.send_lock),
            Rc::clone(&session.loop_gate),
        )
    };
    let step = async { handle.delete_message_requests(&named.1).await };
    match one_send(&lock, &gate, step).await {
        Ok(done) => Ok(came_to(asked.count(), done.deleted(), done.unreadable())),
        Err(error) => {
            if let Some(session) = shared.borrow_mut().session.as_mut() {
                session.request_names.put_back(named);
            }
            Err(delete_fault(&error))
        }
    }
}

/// What the deletion of `asked` requests came to. What was neither deleted nor
/// left is gone: the library did not find it, or it left the list before.
const fn came_to(asked: usize, deleted: usize, unreadable: usize) -> RequestsDeleted {
    RequestsDeleted {
        deleted,
        unreadable,
        gone: asked.saturating_sub(deleted + unreadable),
    }
}

/// Why the texts of a request were not read.
const fn texts_fault(error: &HandleError) -> TextsFault {
    match error {
        HandleError::Closed | HandleError::ActorPanicked => TextsFault::Closed,
        HandleError::NoMessageRequest => TextsFault::Gone,
        HandleError::MessageRequestDamaged => TextsFault::Unreadable,
        _ => TextsFault::Unclassified,
    }
}

/// Why the setting that refuses strangers was not read, or not set.
const fn strangers_fault(error: &HandleError) -> StrangersFault {
    match error {
        HandleError::Closed | HandleError::ActorPanicked => StrangersFault::Closed,
        HandleError::StrangerSettingDamaged => StrangersFault::Damaged,
        _ => StrangersFault::Unclassified,
    }
}

/// Why a request was not accepted.
const fn accept_fault(error: &HandleError) -> AcceptFault {
    match error {
        HandleError::Trust(TrustError::NotAContact) | HandleError::NoMessageRequest => {
            AcceptFault::Gone
        }
        HandleError::MessageRequestDamaged => AcceptFault::Unreadable,
        _ => folded(send_fault(error)),
    }
}

/// The fault of an accept from the fault of the send it is made of.
const fn folded(fault: SendFault) -> AcceptFault {
    match fault {
        SendFault::Paused => AcceptFault::KeysChanged,
        SendFault::RecordsDidNotCheck => AcceptFault::RecordsDidNotCheck,
        SendFault::Unreachable => AcceptFault::Unreachable,
        SendFault::Refused => AcceptFault::Refused,
        SendFault::DeviceRemoved => AcceptFault::DeviceRemoved,
        SendFault::ConversationFull | SendFault::HistoryFull => AcceptFault::HistoryFull,
        SendFault::Busy => AcceptFault::Busy,
        SendFault::Closed => AcceptFault::Closed,
        SendFault::KeysChanged
        | SendFault::NoInbox
        | SendFault::NotAccepted
        | SendFault::NotAContact
        | SendFault::NoDevice
        | SendFault::StoreFailed
        | SendFault::OwnAccount
        | SendFault::OutboxFull
        | SendFault::TooManyUnconfirmed
        | SendFault::NotSent
        | SendFault::NotSaved
        | SendFault::NotThere
        | SendFault::TooLong
        | SendFault::Empty
        | SendFault::Unclassified => AcceptFault::Unclassified,
    }
}

/// Why a request, or the requests of a set, was not deleted.
const fn delete_fault(error: &HandleError) -> RequestDeleteFault {
    match error {
        HandleError::Closed | HandleError::ActorPanicked => RequestDeleteFault::Closed,
        HandleError::DeleteRequest(DeleteRequestError::NotARequest) => {
            RequestDeleteFault::NotARequest
        }
        HandleError::DeleteRequest(DeleteRequestError::Accepted) => RequestDeleteFault::Accepted,
        HandleError::DeleteRequest(DeleteRequestError::Unreadable) => {
            RequestDeleteFault::Unreadable
        }
        HandleError::DeleteRequest(DeleteRequestError::HistoryUnreadable) => {
            RequestDeleteFault::HistoryUnreadable
        }
        HandleError::DeleteRequest(DeleteRequestError::Sdk(SdkError::Store(_)))
        | HandleError::Sdk(SdkError::Store(_)) => RequestDeleteFault::Store,
        _ => RequestDeleteFault::Unclassified,
    }
}

#[cfg(test)]
mod tests;
