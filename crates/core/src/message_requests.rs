// SPDX-License-Identifier: AGPL-3.0-only
//! The rules of the message requests (ADR 0014 section 2.6.2, ADR 0021 section 2.7), as pure
//! values. A message request is a contact written by the first message of an account that is no
//! correspondent. The profile holds at most [`REQUEST_CAP`] of them; at the cap the commit of a
//! new one evicts the one first seen longest ago and refuses only when no request can be evicted,
//! so the cost of a flood falls on unread requests and never locks a new stranger out.
//!
//! A request also holds at most [`SESSION_BYTES_BOUND`] bytes of session rows, so one account
//! cannot grow the profile by itself; the room of its list of seen base keys is the verdict of
//! `base_key_list`, the same for every account. The order of the checks of one commit is the
//! caller's: the room of the list of base keys first, then the room for the request ([`admit`]),
//! then the session bytes ([`check_session_bytes`]).
//!
//! The texts of a request are kept with it, at most [`REQUEST_TEXT_BYTES`] charged bytes of them
//! ([`request_text_fits`]). At the bound the new text is the one that is not kept: the older ones
//! may be owed an acknowledgement, and the first is what the user judges the request by.
//!
//! The user can refuse the first messages of strangers ([`admit_sender`], ADR 0021 section 2.7.1).
//! Who a stranger is has one rule, [`is_stranger`].
//!
//! The records and the removal are in `pigeon-store`; the eviction runs only with the
//! [`EvictionToken`] that [`admit`] returns (ADR 0028 section 2.6), so no caller of the store can
//! evict an account of its own choosing. The constants are bounds, not settings.

use pigeon_crypto::account::ACCOUNT_ID_LEN;
use pigeon_proto::mailbox_v1::limits::MAX_BLOB_BYTES;

use crate::history::charge::{Usage, row_charge};

/// The most message requests a profile holds. Derivation (ADR 0028 section 2.10): a worst request
/// stores 510 556 bytes and adds 2.0 ms to the open. At the default caps 128 requests gave open
/// 977 ms and sum 1 172 ms (over 1 000), 64 gave 746 and 910; 1 024, 512 and 256 were predicted
/// at 2 667, 1 643 and 1 131 ms of open and skipped. At the range maximum 64 gave 862 and 1 095
/// ms, falling to 764 and 945 as the outbox maxima were lowered ("Lowered maximum" there).
pub const REQUEST_CAP: usize = 64;

/// The most bytes of session rows one request holds: one largest blob, the most a stranger can
/// deliver in one message (`MAX_BLOB_BYTES`), so a request never stores more than that.
pub const SESSION_BYTES_BOUND: u64 = MAX_BLOB_BYTES as u64;

/// The most the texts of one request are charged, in bytes: each text costs its stored value and
/// the overhead of a row, as a row of the chat history does (`crate::history::charge`). With
/// [`REQUEST_CAP`] requests the texts of strangers hold at most 4 MiB of the profile. The cost at
/// the open is in ADR 0028 section 2.10.
pub const REQUEST_TEXT_BYTES: u64 = 65_536;

/// Whether one more text, stored as `value_len` bytes, fits a request whose texts are `held`. A
/// total equal to the bound fits; a sum that overflows is over it.
#[must_use]
pub const fn request_text_fits(held: Usage, value_len: u64) -> bool {
    held.charged().saturating_add(row_charge(value_len)) <= REQUEST_TEXT_BYTES
}

/// The account of a request as the store names it: the 32 bytes of an account id.
pub type AccountBytes = [u8; ACCOUNT_ID_LEN];

/// How many requests the profile holds at most: [`RequestCap::FULL`], or a lower value that a
/// test sets. A value above [`REQUEST_CAP`] does not exist, so no caller can raise the cap.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RequestCap(usize);

impl RequestCap {
    /// The cap of a profile: [`REQUEST_CAP`].
    pub const FULL: Self = Self(REQUEST_CAP);

    /// A cap of `requests`, `None` unless it lies in `1..=`[`REQUEST_CAP`].
    #[must_use]
    pub const fn lowered(requests: usize) -> Option<Self> {
        if matches!(requests, 1..=REQUEST_CAP) {
            Some(Self(requests))
        } else {
            None
        }
    }

    /// The number of requests the cap allows.
    #[must_use]
    pub const fn get(self) -> usize {
        self.0
    }
}

/// Why a request is refused. The refusal is final for the blob that caused it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[expect(
    clippy::exhaustive_enums,
    reason = "the limits of a request and the setting; a caller decides what each one means"
)]
pub enum RequestRefusal {
    /// The profile holds the most requests and none of them can be evicted.
    #[error("the profile holds the most message requests and none can be evicted")]
    CapFull,
    /// The session rows of the request would hold more than [`SESSION_BYTES_BOUND`] bytes.
    #[error("the session rows of the message request are over their byte bound")]
    SessionTooLarge,
    /// The profile refuses strangers and the sender is one ([`is_stranger`]).
    #[error("the profile refuses first messages from strangers")]
    Stranger,
}

/// What this device holds of the account that a message names as its sender. The caller reads each
/// fact from the record itself: a record that does not read back is an error of the read, never a
/// `false` here, so damage never makes a stranger.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct KnownSender {
    /// The account is the own one: the sender is another device of the user.
    pub own_account: bool,
    /// The account has a correspondent record: the user added it, wrote to it, replied to it or
    /// accepted it, on this device or on the device that linked this one.
    pub correspondent: bool,
    /// The account has a contact row, which it had before the message: a contact that was only
    /// looked up, or an open request.
    pub contact: bool,
}

/// Whether the sender is a stranger: this device holds neither a correspondent record nor a
/// contact row of it, and it is not the own account. A deleted contact, a deleted request and an
/// evicted one are strangers again; the tombstone of a deletion is no contact row. The queue the
/// message came through never counts.
#[must_use]
pub const fn is_stranger(sender: KnownSender) -> bool {
    !(sender.own_account || sender.correspondent || sender.contact)
}

/// Whether a message of `sender` may go on: always while `refuses_strangers` is off, and only for
/// a sender that is no stranger while it is on.
///
/// # Errors
///
/// [`RequestRefusal::Stranger`].
pub const fn admit_sender(
    refuses_strangers: bool,
    sender: KnownSender,
) -> Result<(), RequestRefusal> {
    if refuses_strangers && is_stranger(sender) {
        Err(RequestRefusal::Stranger)
    } else {
        Ok(())
    }
}

/// Refuses session rows that total more than [`SESSION_BYTES_BOUND`] bytes. A total at the bound
/// is admitted.
///
/// # Errors
///
/// [`RequestRefusal::SessionTooLarge`].
pub fn check_session_bytes(total: u64) -> Result<(), RequestRefusal> {
    if total > SESSION_BYTES_BOUND {
        Err(RequestRefusal::SessionTooLarge)
    } else {
        Ok(())
    }
}

/// Whether a new request needs a victim: the profile holds `count` requests and `cap` allows no
/// more. The caller reads the heads for [`admit`] only then.
#[must_use]
pub const fn needs_eviction(cap: RequestCap, count: usize) -> bool {
    count >= cap.get()
}

/// The head of one request as the store read it: the account, the unix seconds it was first seen
/// at and the exact bytes of the record. The pair of bytes and time agrees only when the caller
/// decoded the time from those bytes; a caller that lies is a deliberate write no type here can
/// refuse, and the store compares the bytes again before it removes anything.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HeadRead {
    account: AccountBytes,
    first_seen: u64,
    bytes: Vec<u8>,
}

impl HeadRead {
    /// The head of the request of `account`, first seen at `first_seen`, stored as `bytes`.
    #[must_use]
    pub const fn new(account: AccountBytes, first_seen: u64, bytes: Vec<u8>) -> Self {
        Self {
            account,
            first_seen,
            bytes,
        }
    }

    /// The account of the request.
    #[must_use]
    pub const fn account(&self) -> &AccountBytes {
        &self.account
    }
}

/// What [`admit`] decided for a new request.
#[derive(Debug)]
#[must_use = "a victim is evicted with its token or the room is not made"]
#[expect(
    clippy::exhaustive_enums,
    reason = "room is there or one victim is named; a caller decides what each one means"
)]
pub enum Admission {
    /// The profile holds fewer requests than the cap: the new one is written as it is.
    Room,
    /// The profile is at the cap: the request named by the token goes first.
    Evict(EvictionToken),
}

/// The decision to evict one request, applied by the store as a compare-and-swap on the three
/// facts it carries (ADR 0028 section 2.6): the victim, the exact bytes of its head and the count
/// of requests it was decided at.
///
/// Private fields, no public constructor, no `Default`, `Clone` or `Deserialize`, consumed by the
/// store: only [`admit`] makes one, and one decision removes one request once.
#[must_use = "a token is applied by the store or dropped; it evicts nothing by itself"]
pub struct EvictionToken {
    victim: AccountBytes,
    head: Vec<u8>,
    count: usize,
}

impl EvictionToken {
    /// The account of the request to evict, for a caller that skips a victim it cannot evict and
    /// asks [`admit`] again without it.
    #[must_use]
    pub const fn victim(&self) -> &AccountBytes {
        &self.victim
    }

    /// Consumes the token into the three facts the store compares before it removes anything:
    /// the account of the request to evict, the bytes of the head the decision was made from
    /// (the request is removed only while its head still holds them) and how many requests the
    /// profile held then (only while it still holds that many).
    #[must_use]
    pub fn into_parts(self) -> (AccountBytes, Vec<u8>, usize) {
        (self.victim, self.head, self.count)
    }
}

/// The length of the head, never its bytes or the account: a log line has no use for them.
impl std::fmt::Debug for EvictionToken {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("EvictionToken")
            .field("head_len", &self.head.len())
            .field("count", &self.count)
            .finish_non_exhaustive()
    }
}

/// The room for the new request of `newcomer` in a profile that holds `count` requests, whose
/// heads that read back are `heads`: [`Admission::Room`] below the cap, and at it the request first
/// seen longest ago, ties to the lowest account. A first-seen time in the future is kept like any
/// other and goes only when it is the oldest. The newcomer is never its own victim.
///
/// `heads` is read only when [`needs_eviction`]; it may be empty below the cap.
///
/// # Errors
///
/// [`RequestRefusal::CapFull`] when the profile is at the cap and `heads` holds no request but
/// the newcomer: the new message is refused for good, never kept for a retry.
pub fn admit(
    cap: RequestCap,
    newcomer: &AccountBytes,
    count: usize,
    heads: &[HeadRead],
) -> Result<Admission, RequestRefusal> {
    if !needs_eviction(cap, count) {
        return Ok(Admission::Room);
    }
    let victim = heads
        .iter()
        .filter(|head| head.account != *newcomer)
        .min_by_key(|head| (head.first_seen, head.account))
        .ok_or(RequestRefusal::CapFull)?;
    Ok(Admission::Evict(EvictionToken {
        victim: victim.account,
        head: victim.bytes.clone(),
        count,
    }))
}

#[cfg(test)]
mod tests;
