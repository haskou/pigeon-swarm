// SPDX-License-Identifier: AGPL-3.0-only
//! The message-request bookkeeping of the transaction of step 6 (ADR 0014 section 2.6.2, ADR 0021
//! section 2.7): a contact written by the first message of an account that is no correspondent is
//! a message request, and its commit keeps the profile within the bounds of
//! `pigeon_core::message_requests`. The rules are core's; this module reads the records, asks the
//! rules and applies the answer in the same transaction.
//!
//! For a contact with no correspondent record, in this order: the head is written when the
//! account has none, after the room for it was made (the request first seen longest ago is
//! evicted at the cap, never the new one); the session bytes of the account are checked. The
//! base key of the message is listed before, for every account alike (`base_keys.rs`). Any
//! refusal rolls the whole commit back and is permanent. An accepted correspondent is not
//! touched. The eviction skips a victim that does not read back and takes the next one.

use pigeon_core::base_key_list::BaseKeysFull;
use pigeon_core::message_requests::{
    Admission, RequestCap, RequestRefusal, admit, check_session_bytes, needs_eviction,
};
use pigeon_crypto::account::AccountId;
use pigeon_store::{
    correspondents,
    database::Transaction,
    error::{MessageRequestError, StoreError},
    message_requests::{self, RequestHead},
    sessions,
};

use super::super::{ProfileInbox, ReceiveError, contention};
use crate::error::SdkError;

/// What the writes of the transaction of step 6 fail with: an error that is a [`ReceiveError`]
/// already (a limit of a message request, which refuses the message for good), or an error of the
/// store or of the contact rules, kept as it was raised so that its class and its contention do
/// not change with the path.
pub(in super::super) enum StepError {
    /// An error that is the result of the receive already.
    Receive(ReceiveError),
    /// An error of the store.
    Store(StoreError),
    /// An error of the contact rules.
    Sdk(SdkError),
}

impl From<StoreError> for StepError {
    fn from(error: StoreError) -> Self {
        Self::Store(error)
    }
}

impl From<SdkError> for StepError {
    fn from(error: SdkError) -> Self {
        Self::Sdk(error)
    }
}

impl From<RequestRefusal> for StepError {
    fn from(refusal: RequestRefusal) -> Self {
        Self::Receive(refusal.into())
    }
}

impl From<BaseKeysFull> for StepError {
    fn from(full: BaseKeysFull) -> Self {
        Self::Receive(full.into())
    }
}

impl From<ReceiveError> for StepError {
    fn from(error: ReceiveError) -> Self {
        Self::Receive(error)
    }
}

impl StepError {
    /// The error of a commit that stored a contact: a lost compare-and-swap is contention.
    pub(in super::super) fn of_contact_commit(self) -> ReceiveError {
        match self {
            Self::Receive(error) => error,
            Self::Store(error) => contention(SdkError::from(error)),
            Self::Sdk(error) => contention(error),
        }
    }

    /// The error of a commit that stored no contact (the message of a sibling device).
    pub(in super::super) fn of_own_commit(self) -> ReceiveError {
        match self {
            Self::Receive(error) => error,
            Self::Store(error) => ReceiveError::from(error),
            Self::Sdk(error) => ReceiveError::from(error),
        }
    }
}

/// What a commit of a contact's first message tells the bookkeeping of the request.
pub(in super::super) struct RequestCommit<'a> {
    /// The account the message came from.
    pub(in super::super) account: &'a AccountId,
    /// Whether the write of the contact removed the tombstone of a deleted account.
    pub(in super::super) tombstone_removed: bool,
    /// The clock of the commit, unix seconds: the first-seen time of a new request.
    pub(in super::super) now: u64,
}

/// The most requests the profile holds: the full cap, or the lower one a test sets (never a
/// higher one), to run a flood of a few strangers.
#[cfg(test)]
pub(in super::super) fn request_cap() -> RequestCap {
    super::super::tests::request_cap_override().unwrap_or(RequestCap::FULL)
}

/// The most requests the profile holds: the full cap.
#[cfg(not(test))]
pub(in super::super) const fn request_cap() -> RequestCap {
    RequestCap::FULL
}

impl ProfileInbox<'_> {
    /// The request bookkeeping of one commit of a contact (module documentation). Nothing for a
    /// correspondent.
    pub(in super::super) fn keep_request_in(
        &self,
        transaction: &Transaction<'_>,
        commit: &RequestCommit<'_>,
    ) -> Result<(), StepError> {
        let account = commit.account.as_bytes();
        if correspondents::contains_in(transaction, commit.account)? {
            return Ok(());
        }
        if message_requests::head_in(transaction, account)?.is_none() {
            self.make_room_in(transaction, commit)?;
            let head = RequestHead::new(commit.now, commit.tombstone_removed);
            message_requests::write_head_in(transaction, account, &head)?;
        }
        check_session_bytes_in(transaction, commit.account)?;
        Ok(())
    }

    /// Makes room for the new request of `commit.account`: nothing below the cap, and at it the
    /// eviction of the request first seen longest ago. A victim that does not read back, or that
    /// turns out to be accepted, is skipped; with none left the message is refused.
    fn make_room_in(
        &self,
        transaction: &Transaction<'_>,
        commit: &RequestCommit<'_>,
    ) -> Result<(), StepError> {
        let (cap, newcomer) = (request_cap(), commit.account.as_bytes());
        let count = message_requests::count_in(transaction)?;
        let mut heads = if needs_eviction(cap, count) {
            message_requests::heads_in(transaction)?
        } else {
            Vec::new()
        };
        // Each pass evicts or drops one head, so one pass more than the heads is the most it takes
        // to reach the refusal of `admit`: the loop ends whatever a skip does to `heads`.
        for _ in 0..=heads.len() {
            let token = match admit(cap, newcomer, count, &heads)? {
                Admission::Room => return Ok(()),
                Admission::Evict(token) => token,
            };
            let victim = *token.victim();
            let settings = self.profile.outbox_settings();
            match message_requests::evict_in(transaction, &settings, token, commit.now) {
                Ok(()) => {
                    tracing::info!("a message request was evicted to make room for a new one");
                    return Ok(());
                }
                Err(StoreError::MessageRequest(
                    MessageRequestError::RequestUnreadable | MessageRequestError::RequestAccepted,
                )) => {
                    tracing::warn!("a message request that cannot be evicted was skipped");
                    heads.retain(|head| *head.account() != victim);
                }
                Err(other) => return Err(other.into()),
            }
        }
        Err(RequestRefusal::CapFull.into())
    }
}

/// Refuses an established message of a request whose session rows hold more than the byte bound;
/// an account with no head is not checked.
pub(in super::super) fn check_established_request_in(
    transaction: &Transaction<'_>,
    account: &AccountId,
) -> Result<(), ReceiveError> {
    if message_requests::head_in(transaction, account.as_bytes())?.is_none() {
        return Ok(());
    }
    check_session_bytes_in(transaction, account)
}

/// The one check of the session bytes of an account, whichever commit asks.
fn check_session_bytes_in(
    transaction: &Transaction<'_>,
    account: &AccountId,
) -> Result<(), ReceiveError> {
    check_session_bytes(sessions::account_bytes_in(transaction, account)?)?;
    Ok(())
}
