// SPDX-License-Identifier: AGPL-3.0-only
//! The message-request bookkeeping of the transaction of step 6 (ADR 0014 section 2.6.2, ADR 0021
//! section 2.7): a contact written by the first message of an account that is no correspondent is
//! a message request, and its commit keeps the profile within the bounds of
//! `pigeon_core::message_requests`. The rules are core's; this module reads the records, asks the
//! rules and applies the answer in the same transaction.
//!
//! For a contact with no correspondent record, in this order: a stranger is refused while the
//! profile refuses them (`strangers.rs`); the head is written when the
//! account has none, after the room for it was made (the request first seen longest ago is
//! evicted at the cap, never the new one); the session bytes of the account are checked. The
//! base key of the message is listed before, for every account alike (`base_keys.rs`). Any
//! refusal rolls the whole commit back and is permanent. An accepted correspondent is not
//! touched. The eviction skips a victim that does not read back and takes the next one.
//!
//! The bookkeeping gives back the [`RequestStanding`] of the account, and the commit decides on it
//! after the verdict of the seen ids: [`refuse_replayed_request`] is the one rule that a text this
//! device showed (or whose time is refused), and a message with no text, build no new request.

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

use super::super::{ProfileInbox, ReceiveError, contention, strangers::refuse_new_stranger_in};
use crate::{error::SdkError, profile::sessions::seen_verdict::SeenVerdict};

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

/// What the profile held for the account of a commit before it: the standing the bookkeeping of
/// the request reads, in one place, for every rule that depends on it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(in super::super) enum RequestStanding {
    /// The account has a correspondent record: the user accepted it.
    Accepted,
    /// The account has the head of a request that an earlier commit wrote.
    Open,
    /// The account had neither: this commit writes its head, the first sight of the request.
    New,
}

/// What a commit of a contact's first message tells the bookkeeping of the request.
pub(in super::super) struct RequestCommit<'a> {
    /// The account the message came from.
    pub(in super::super) account: &'a AccountId,
    /// Whether the write of the contact removed the tombstone of a deleted account.
    pub(in super::super) tombstone_removed: bool,
    /// Whether the profile held a contact row of the account before the commit.
    pub(in super::super) contact_held: bool,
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
    /// The request bookkeeping of one commit of a contact (module documentation), and the
    /// standing the account had before it. Nothing is written for a correspondent.
    pub(in super::super) fn keep_request_in(
        &self,
        transaction: &Transaction<'_>,
        commit: &RequestCommit<'_>,
    ) -> Result<RequestStanding, StepError> {
        let account = commit.account.as_bytes();
        if correspondents::contains_in(transaction, commit.account)? {
            return Ok(RequestStanding::Accepted);
        }
        refuse_new_stranger_in(transaction, commit.contact_held)?;
        let standing = if message_requests::head_in(transaction, account)?.is_none() {
            self.make_room_in(transaction, commit)?;
            let head = RequestHead::new(commit.now, commit.tombstone_removed);
            message_requests::write_head_in(transaction, account, &head)?;
            RequestStanding::New
        } else {
            RequestStanding::Open
        };
        check_session_bytes_in(transaction, commit.account)?;
        Ok(standing)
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
                    tracing::info!(
                        "a message request is evicted for a new one if the commit succeeds"
                    );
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

/// Refuses the first sight of a request whose text this device showed before, whose sender time is
/// refused, or that carries no text (`text` is false: a write grant alone). The commit rolls back
/// whole, so a text that the user deleted, or that a node delivers again, builds no request, and a
/// message with nothing to read makes no empty one and evicts no other. The error of a copy is what
/// its open gives when the request exists: [`ReceiveError::AlreadyShown`] or the refusal of the
/// time; that of a message with no text is [`ReceiveError::RequestWithoutText`]. Either way the
/// blob is done and nothing is acknowledged. A request that exists and an accepted account are not
/// refused.
///
/// The rule runs after the base key, the session, [`ProfileInbox::keep_request_in`] and the
/// verdict of the seen ids, in the transaction of step 6.
///
/// # Errors
///
/// [`StepError::Receive`] with the refusal, for the standing [`RequestStanding::New`].
#[deny(clippy::wildcard_enum_match_arm)]
pub(in super::super) fn refuse_replayed_request(
    standing: RequestStanding,
    text: bool,
    verdict: &SeenVerdict,
) -> Result<(), StepError> {
    match (standing, text, verdict) {
        (RequestStanding::New, false, _) => Err(ReceiveError::RequestWithoutText.into()),
        (RequestStanding::New, true, SeenVerdict::Shown(_)) => {
            Err(ReceiveError::AlreadyShown.into())
        }
        (RequestStanding::New, true, SeenVerdict::Refused(refusal)) => {
            Err(ReceiveError::from(*refusal).into())
        }
        (RequestStanding::New, true, SeenVerdict::Unseen)
        | (RequestStanding::Open | RequestStanding::Accepted, _, _) => Ok(()),
    }
}

/// Refuses an established message of a request whose session rows hold more than the byte bound,
/// and says whether the account has an open request; one with no head is not checked.
pub(in super::super) fn check_established_request_in(
    transaction: &Transaction<'_>,
    account: &AccountId,
) -> Result<bool, ReceiveError> {
    if message_requests::head_in(transaction, account.as_bytes())?.is_none() {
        return Ok(false);
    }
    check_session_bytes_in(transaction, account)?;
    Ok(true)
}

/// The one check of the session bytes of an account, whichever commit asks.
fn check_session_bytes_in(
    transaction: &Transaction<'_>,
    account: &AccountId,
) -> Result<(), ReceiveError> {
    check_session_bytes(sessions::account_bytes_in(transaction, account)?)?;
    Ok(())
}
