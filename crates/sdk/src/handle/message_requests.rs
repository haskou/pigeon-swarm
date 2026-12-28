// SPDX-License-Identifier: AGPL-3.0-only
//! The message requests through the owned handle: the accounts that wrote a first message and that
//! the user did not accept, apart from the contacts, newest first and read page by page, and the
//! delete of one request or of many (ADR 0021 section 2.7, ADR 0028 section 2.9), and the
//! setting that refuses the first messages of strangers (ADR 0021 section 2.7.1).
//!
//! The types are the sdk's own. A page names strangers, so it is classed secret: no `Debug`,
//! `Display`, `Clone` or `Serialize`, and no log line prints it. It holds no message text: what a
//! request wrote is read by a call of its own ([`Handle::message_request_texts`]). A name is
//! untrusted text that the account chose, shown only from a held profile whose signatures verify; a
//! request that has no such profile has no name, never a name the first message claimed. Which
//! cursors still hold is the rule of `contact_list/revision.rs`, and the order of the rows is the
//! one of `pigeon_store::message_requests::page_in`, which reads the contacts of one page only.

use std::future::Future;

use pigeon_store::{
    error::{MessageRequestError, StoreError},
    message_requests::{DeletedRequests, RequestName},
};

use super::{
    Handle, HandleError, MessageRequestPageSize,
    command::Command,
    contact_list::{ContactTrustState, Revision, Revisions, chosen_name, cut_page},
    conversations::Order,
    local_read::LocalRead,
    wire::Slot,
};
use crate::{
    error::{SdkError, StoreCause},
    identifiers::AccountId,
    linking_code::CheckCode,
    messenger::{ListedMessageRequest, MessageRequestListing, MessageRequestTexts},
};

/// Where a page of the list of message requests starts: the number of rows before it, in the order
/// of the list the page before it was cut from. The owner thread alone makes it, and it has no
/// constructor from numbers, so a caller can only hand back a cursor that a page gave it. It names
/// no account. Public data.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MessageRequestCursor {
    /// The order of the list the position counts in.
    revision: Revision,
    /// The number of rows before the page.
    position: usize,
}

impl MessageRequestCursor {
    /// The number of rows before the page: where the store starts reading.
    pub(super) const fn position(self) -> usize {
        self.position
    }
}

/// The name of one message request, as a page of the list gave it: what
/// [`Handle::delete_message_requests`] takes. It means that request and none of the same account
/// first seen in another second, because it holds the account and the time the request was first
/// seen, or that its head did not read back; one that did not read back is never taken for one that
/// does. Only a page makes it, and it holds after the list changed: what it names is then gone. No
/// `Debug`, `Display`, `Clone` or `Serialize`: it names a stranger of the user.
pub struct MessageRequestName(RequestName);

impl MessageRequestName {
    /// The name as the store reads it.
    pub(super) const fn stored(&self) -> RequestName {
        self.0
    }
}

/// One open request: the account, when it was first seen, its trust state and the name it chose,
/// if a profile held for it verifies. No `Debug`, `Display`, `Clone` or `Serialize`: it names a
/// stranger of the user.
pub struct MessageRequestRow {
    request: RequestName,
    account_id: AccountId,
    first_seen: u64,
    trust: ContactTrustState,
    name: Option<String>,
}

impl MessageRequestRow {
    /// The account of the request: the id every command on one request takes.
    #[must_use]
    pub const fn account_id(&self) -> AccountId {
        self.account_id
    }

    /// The name of this request for [`Handle::delete_message_requests`].
    #[must_use]
    pub const fn request_name(&self) -> MessageRequestName {
        MessageRequestName(self.request)
    }

    /// The account number of the account, made as the one of a contact is
    /// ([`ContactRow::account_number`](super::ContactRow::account_number)).
    #[must_use]
    pub fn account_number(&self) -> CheckCode {
        CheckCode::of(&self.account_id)
    }

    /// The unix seconds the request was first seen at, by the clock of this device.
    #[must_use]
    pub const fn first_seen(&self) -> u64 {
        self.first_seen
    }

    /// The trust state of the account, read when the page was made: what its trust record
    /// stores. A request is never verified by the sender's claim, so a front end shows the state
    /// as unconfirmed unless the user compared the safety number.
    #[must_use]
    pub const fn trust(&self) -> ContactTrustState {
        self.trust
    }

    /// The name the account chose, only when the profile held for it verifies against the keys
    /// of its contact record and one character of the name draws something. `None` otherwise: a
    /// front end shows the account id. The name is untrusted text of at most 128 bytes with no
    /// control character, chosen by the sender, never confirmed.
    #[must_use]
    pub fn display_name(&self) -> Option<&str> {
        self.name.as_deref()
    }

    /// The row of a listed request.
    fn of(listed: ListedMessageRequest) -> Self {
        Self {
            request: listed.request,
            account_id: AccountId::from_crypto(listed.account_id),
            first_seen: listed.first_seen,
            trust: ContactTrustState::of(listed.trust),
            name: chosen_name(listed.display_name),
        }
    }
}

/// One page of the list of message requests. A page can hold fewer rows than were asked for, or
/// none, and still have a next cursor: a request whose records do not read back keeps its place in
/// the list and has no row ([`MessageRequestPage::left_out`]). Only a page with no cursor is the
/// last one. No `Debug`, `Display`, `Clone` or `Serialize`: it names strangers of the user.
pub struct MessageRequestPage {
    rows: Vec<MessageRequestRow>,
    next: Option<MessageRequestCursor>,
    total: usize,
    left_out: usize,
    left_out_names: Vec<RequestName>,
    unreadable: usize,
    unreadable_names: Vec<RequestName>,
}

impl MessageRequestPage {
    /// The rows of the page, in the order of the list.
    #[must_use]
    pub fn rows(&self) -> &[MessageRequestRow] {
        &self.rows
    }

    /// The rows of the page, moved out.
    #[must_use]
    pub fn into_rows(self) -> Vec<MessageRequestRow> {
        self.rows
    }

    /// Where the next page starts; `None` when this page reaches the end of the list.
    #[must_use]
    pub const fn next_cursor(&self) -> Option<MessageRequestCursor> {
        self.next
    }

    /// How many requests the whole list holds, as this page was made: every place in its order,
    /// those of the requests with no row ([`MessageRequestPage::left_out`]) included.
    #[must_use]
    pub const fn total(&self) -> usize {
        self.total
    }

    /// How many requests of this page have no row: their contact is missing, does not read back or
    /// stands beside the tombstone of a deleted contact, or their trust record does not read back
    /// (one that is missing is the normal state). The count of this page alone, because no other
    /// contact is read: add those of every page for the whole list. Such a request keeps its place
    /// in the list.
    #[must_use]
    pub const fn left_out(&self) -> usize {
        self.left_out
    }

    /// The names of the requests among [`MessageRequestPage::left_out`] that a delete can remove:
    /// those whose trust record alone does not read back. One whose contact is the reason has no
    /// name, because no delete removes it.
    #[must_use]
    pub fn left_out_names(&self) -> Vec<MessageRequestName> {
        named(&self.left_out_names)
    }

    /// How many requests of the whole list have no place in it, because their head or their
    /// correspondent record does not read back, when this page was made.
    #[must_use]
    pub const fn unreadable(&self) -> usize {
        self.unreadable
    }

    /// The names of the requests among [`MessageRequestPage::unreadable`] that a delete can be asked
    /// for: those with a damaged head. They are of the whole list, so every page gives the same
    /// ones. An account that has a correspondent record, damaged or not, is no request and has no
    /// name, and neither has a head that names no account. The contact of such a request is not read
    /// here: when it is damaged too, the delete leaves the request and counts it
    /// ([`DeletedMessageRequests::unreadable`]).
    #[must_use]
    pub fn unreadable_names(&self) -> Vec<MessageRequestName> {
        named(&self.unreadable_names)
    }

    /// The page that `listing` holds, read at the position `cursor` names (`None`: the start) for
    /// at most `size` rows. `revisions` is what the owner thread remembers of the order of the
    /// list; this read becomes its last.
    ///
    /// # Errors
    /// [`HandleError::MessageRequestsChanged`] for a cursor that was made at another order of the
    /// list, or by another owner thread.
    pub(super) fn of(
        listing: MessageRequestListing,
        cursor: Option<MessageRequestCursor>,
        size: MessageRequestPageSize,
        revisions: &mut Revisions<Order>,
    ) -> Result<Self, HandleError> {
        let total = listing.order.len();
        let cut = cut_page(
            revisions,
            listing.order,
            cursor.map(|cursor| (cursor.revision, cursor.position)),
            size.rows(),
        )
        .ok_or(HandleError::MessageRequestsChanged)?;
        Ok(Self {
            rows: listing
                .requests
                .into_iter()
                .map(MessageRequestRow::of)
                .collect(),
            next: cut
                .next
                .map(|(revision, position)| MessageRequestCursor { revision, position }),
            total,
            left_out: listing.left_out,
            left_out_names: listing.left_out_names,
            unreadable: listing.unreadable,
            unreadable_names: listing.unreadable_names,
        })
    }
}

/// The names a caller gets for `requests`.
fn named(requests: &[RequestName]) -> Vec<MessageRequestName> {
    requests.iter().copied().map(MessageRequestName).collect()
}

/// What became of the requests a delete of many was asked for: how many were deleted, how many stay
/// because a record of theirs does not read back, and how many were not there any more. Together
/// they are the names that were given, each counted once. Public data: three counts.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DeletedMessageRequests {
    deleted: usize,
    unreadable: usize,
    gone: usize,
}

impl DeletedMessageRequests {
    /// The counts of what the store did.
    pub(super) fn of(deleted: &DeletedRequests) -> Self {
        Self {
            deleted: deleted.removed().len(),
            unreadable: deleted.unreadable(),
            gone: deleted.gone(),
        }
    }

    /// How many requests were deleted, each with everything this device kept of it.
    #[must_use]
    pub const fn deleted(&self) -> usize {
        self.deleted
    }

    /// How many named requests are still there because their contact record does not read back, or
    /// their history counter when the call had no other request to delete. A request with a damaged
    /// head, trust record or list of base keys is deleted.
    #[must_use]
    pub const fn unreadable(&self) -> usize {
        self.unreadable
    }

    /// How many named requests were not there any more: evicted, deleted, accepted, or replaced by a
    /// newer request of the same account, which stays.
    #[must_use]
    pub const fn gone(&self) -> usize {
        self.gone
    }
}

/// The error of the setting as the caller sees it: a damaged record has a name of its own.
pub(super) fn setting_error(error: StoreError) -> HandleError {
    match error {
        StoreError::MessageRequest(MessageRequestError::StrangerSettingMalformed) => {
            HandleError::StrangerSettingDamaged
        }
        other => HandleError::Sdk(SdkError::from(other)),
    }
}

/// The error of a read of the texts of one request as the caller sees it: an account with no
/// request and a request that does not read back have a name of their own.
pub(super) fn texts_error(error: SdkError) -> HandleError {
    match error {
        SdkError::Store(StoreCause(StoreError::MessageRequest(
            MessageRequestError::NotARequest,
        ))) => HandleError::NoMessageRequest,
        other => acceptance_error(other),
    }
}

/// The error of an operation that accepts an account (an accept, a send, an add) as the caller sees
/// it: a request that does not read back has a name of its own, because deleting the request is the
/// only way out. Every other error comes through unchanged.
pub(super) fn acceptance_error(error: SdkError) -> HandleError {
    match error {
        SdkError::Store(StoreCause(StoreError::MessageRequest(
            MessageRequestError::RequestMalformed,
        ))) => HandleError::MessageRequestDamaged,
        other => HandleError::Sdk(other),
    }
}

impl Handle {
    /// One page of the message requests: at most `size` rows from `cursor` on, or from the first
    /// row when there is none. A profile with no request gives an empty page with no cursor.
    ///
    /// **Who is listed.** The accounts that sent a first message and that the user did not accept:
    /// an account the user added, wrote to, replied to or accepted is a contact and is never a
    /// request (see [`Handle::contact_list`]); neither is the own account. The list holds at most
    /// 64 requests: at the cap, a new request evicts the one first seen longest ago.
    ///
    /// **Order.** Newest first, by the time this device first saw the request, then by the bytes
    /// of the account. The order is total and the same on every call. A row carries no message
    /// text.
    ///
    /// **Pages.** Every call reads the list anew. A cursor is a position in the order of the list
    /// and holds as long as that order does. When a request arrived, was accepted, deleted or
    /// evicted since the page that gave the cursor, the call is refused with
    /// [`HandleError::MessageRequestsChanged`] and gives no row: read from the first page again. A
    /// cursor of another handle is refused the same way. A page can be short, or empty, and still
    /// have a next cursor ([`MessageRequestPage::left_out`]).
    ///
    /// **Cost.** It asks no node and sends nothing. It reads the profile file only: the heads of
    /// all requests for the order, and the contacts of the page alone. No device key of a sender
    /// is checked; a request with a held profile costs the signature checks of that profile and of
    /// the identity document of its sender.
    ///
    /// # Errors
    /// The future gives [`HandleError::MessageRequestsChanged`] for a cursor that was made at
    /// another order of the list, and [`HandleError::Sdk`] when the database fails. A record of one
    /// request that does not read back is not an error: the page counts it
    /// ([`MessageRequestPage::left_out`], [`MessageRequestPage::unreadable`]).
    pub fn message_requests(
        &self,
        cursor: Option<MessageRequestCursor>,
        size: MessageRequestPageSize,
    ) -> impl Future<Output = Result<MessageRequestPage, HandleError>> + Send + use<> {
        self.read(|reply| LocalRead::MessageRequests {
            cursor: Slot::new(cursor),
            size: Slot::new(size),
            reply,
        })
    }

    /// Every text of the message request of `account` that this device keeps, oldest first, with
    /// the local time each was opened at, and whether a text was not kept because the request was
    /// full. One answer of at most 61 texts and 64 KiB, so there are no pages. The sender is
    /// **unconfirmed**: show the texts as coming from the account id, never from a verified name.
    /// The texts are kept until the user accepts the request, which moves them into the chat
    /// history, or until the request is deleted or evicted. Reading them sends nothing, marks
    /// nothing as read and asks no node.
    ///
    /// # Errors
    /// The future gives [`HandleError::NoMessageRequest`] for an account that has no request
    /// (never seen, accepted, deleted or evicted), [`HandleError::MessageRequestDamaged`] for a
    /// request whose records do not read back, whose delete is the way out, and
    /// [`HandleError::Sdk`] when the database fails.
    pub fn message_request_texts(
        &self,
        account: &AccountId,
    ) -> impl Future<Output = Result<MessageRequestTexts, HandleError>> + Send + use<> {
        self.read(|reply| LocalRead::MessageRequestTexts {
            account: Slot::new(*account),
            reply,
        })
    }

    /// Deletes the message request of `account` with everything this device kept for it, in one
    /// transaction: its texts, its contact record, its sessions, its cached public profile, every
    /// queued copy for it, its history, its trust and grant records, and what it sent to this
    /// device before the user decided. A tombstone is written back only where the request had
    /// removed one. Nothing is sent: the sender is told nothing, no acknowledgement and no answer,
    /// so it cannot tell a deleted request from an unread one.
    ///
    /// What stays: the ids of the texts this device already showed, which expire on their own, so
    /// a copy of a text that was shown builds no request again. The acknowledgements still owed
    /// for the account are settled, so accepting the same account later acknowledges no text that
    /// was deleted. The account can write again: a first message on a new session may make a new
    /// request. A later message of this account on the old session does not open here. Its sender
    /// seals the text again on a new session after the re-seal wait, and it then appears as a
    /// message request, unless this device refuses strangers. The deletion is
    /// not synchronised to the other devices of the user, which keep their own copy of the request
    /// until they delete it too.
    ///
    /// # Errors
    /// The future gives [`HandleError::DeleteRequest`] with [`DeleteRequestError::NotARequest`]
    /// for an account that has no request, [`DeleteRequestError::Accepted`] for an accepted
    /// account (a contact is deleted by [`Handle::delete_contact`]),
    /// [`DeleteRequestError::Unreadable`] for a request whose contact record or history counter
    /// does not read back (a damaged head or list of base keys does not stop the delete),
    /// [`DeleteRequestError::HistoryUnreadable`] when the history counter of another conversation
    /// does not read back, and [`DeleteRequestError::Sdk`] when the database fails. No row is
    /// changed in any of them.
    ///
    /// [`DeleteRequestError::NotARequest`]: crate::error::DeleteRequestError::NotARequest
    /// [`DeleteRequestError::Accepted`]: crate::error::DeleteRequestError::Accepted
    /// [`DeleteRequestError::Unreadable`]: crate::error::DeleteRequestError::Unreadable
    /// [`DeleteRequestError::HistoryUnreadable`]: crate::error::DeleteRequestError::HistoryUnreadable
    /// [`DeleteRequestError::Sdk`]: crate::error::DeleteRequestError::Sdk
    pub fn delete_message_request(
        &self,
        account: &AccountId,
    ) -> impl Future<Output = Result<(), HandleError>> + Send + use<> {
        self.call(|reply| Command::DeleteMessageRequest {
            account: Slot::new(*account),
            reply,
        })
    }

    /// Deletes the message requests that `requests` names, each as
    /// [`Handle::delete_message_request`] deletes one, in one transaction, and no other: a request
    /// that arrived after the list was read stays, and so does one that does not read back, unless
    /// it is named. The names come from the list the person saw
    /// ([`MessageRequestRow::request_name`], [`MessageRequestPage::left_out_names`],
    /// [`MessageRequestPage::unreadable_names`]).
    ///
    /// A named request that is not there any more changes nothing, does not stop the others and is
    /// counted ([`DeletedMessageRequests::gone`]); one that the delete of one refuses as unreadable
    /// stays and is counted ([`DeletedMessageRequests::unreadable`]). An accepted account is never
    /// deleted. A text that a named request got after the list was read goes with it. A name given
    /// twice counts once. Nothing is sent.
    ///
    /// # Errors
    /// The future gives [`HandleError::Sdk`] when the database fails, and
    /// [`HandleError::DeleteRequest`] with [`DeleteRequestError::HistoryUnreadable`] when a request
    /// is to be deleted while the history counter of any other conversation does not read back; no
    /// request is deleted then. [`HandleError::Closed`] when a close came before the last stored
    /// request was reached: no request is deleted then either.
    ///
    /// [`DeleteRequestError::HistoryUnreadable`]: crate::error::DeleteRequestError::HistoryUnreadable
    pub fn delete_message_requests(
        &self,
        requests: &[MessageRequestName],
    ) -> impl Future<Output = Result<DeletedMessageRequests, HandleError>> + Send + use<> {
        let requests = requests
            .iter()
            .map(|request| MessageRequestName(request.stored()))
            .collect();
        self.call(|reply| Command::DeleteMessageRequests {
            requests: Slot::new(requests),
            reply,
        })
    }

    /// Whether this device refuses the first messages of strangers. Off unless
    /// [`Handle::set_refuse_strangers`] turned it on.
    ///
    /// # Errors
    /// The future gives [`HandleError::StrangerSettingDamaged`] for a record that does not read
    /// back: the setting then counts as on until it is set again. [`HandleError::Sdk`] when the
    /// database fails.
    pub fn refuses_strangers(
        &self,
    ) -> impl Future<Output = Result<bool, HandleError>> + Send + use<> {
        self.read(|reply| LocalRead::RefusesStrangers { reply })
    }

    /// Turns the refusal of the first messages of strangers on or off. While it is on, a message
    /// of an account that is neither a contact nor an open request of this device is dropped: it is
    /// never decrypted, leaves nothing in the profile and cannot be read later. An account the
    /// user added, looked up or accepted on this device, an account carried from the device that
    /// linked this one and the other devices of the user still get through. The requests in the
    /// list stay until the user accepts or deletes them.
    ///
    /// **What it does not do.** It holds for this device alone: the other devices of the user keep
    /// their own setting, and an account accepted on one of them only is a stranger here. The node
    /// still stores the messages until this device reads them, and they still use up the hourly
    /// limits of the queue of this device. The sender is told nothing, but the node can tell a
    /// dropped message from an opened one (ADR 0021 section 4). It does not block a contact.
    ///
    /// # Errors
    /// The future gives [`HandleError::Sdk`] when the database fails; the setting is as before
    /// then.
    pub fn set_refuse_strangers(
        &self,
        refuse: bool,
    ) -> impl Future<Output = Result<(), HandleError>> + Send + use<> {
        self.call(|reply| Command::SetRefuseStrangers {
            refuse: Slot::new(refuse),
            reply,
        })
    }
}
