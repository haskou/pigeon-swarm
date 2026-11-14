// SPDX-License-Identifier: AGPL-3.0-only
//! The response budget of `/pigeon/mailbox/1` (PS-596, ADR 0021 section 2.14,
//! holder SL-HOLD-PS596 H2): how many bytes of answers the node holds at once,
//! in all and for each source prefix.
//!
//! An answer is reserved **on the loop, after the class slot and before the job
//! is spawned**, for the largest answer of the kind of request ([`answer_reserve`]),
//! from the global budget and from the share of the source prefix of the caller,
//! both or neither. The reserve is a [`ResponseHold`] that goes with the answer
//! to the codec and is dropped when the write ends or its future is dropped, so
//! a reader that does not read keeps its reserve until the request timeout and
//! never longer. A request that finds no room is answered `INTERNAL`, nothing is
//! spawned and nothing stays reserved.
//!
//! A caller without a source prefix (an address the node cannot map) has a
//! bucket of its own, shared by every such caller: never "no limit".

use std::{
    collections::HashMap,
    sync::{Arc, Mutex, PoisonError},
};

use pigeon_net::mailbox_v1::{ByteBudget, Reserve};
use pigeon_proto::mailbox_v1::{
    Request,
    limits::{
        MAX_FETCH_LINKING_BUNDLE_RESPONSE_BYTES, MAX_RESPONSE_BYTES, MAX_SMALL_RESPONSE_BYTES,
    },
};

use crate::{config::MailboxBudgets, connection_gate::SourcePrefix};

/// The most bytes the answer to `request` may be. The `match` has no catch-all
/// arm, so a new kind of request does not compile until it has an answer size:
/// a kind that reserved too little would hold more memory than its budget says.
pub(super) const fn answer_reserve(request: &Request) -> usize {
    match request {
        // The blobs of a mailbox or of an intro queue: the largest answer of the
        // protocol, which is also what one prefix can always hold.
        Request::Get(_) | Request::ReadIntro(_) => MAX_RESPONSE_BYTES,
        Request::FetchLinkingBundle(_) => MAX_FETCH_LINKING_BUNDLE_RESPONSE_BYTES,
        // A nonce, a ticket, a node time or an error code, and the answers that
        // say only "done".
        Request::Register(_)
        | Request::Put(_)
        | Request::PutIntro(_)
        | Request::PublishLinkingBundle(_)
        | Request::CloseLinking(_)
        | Request::ConfirmLinkingIntro(_)
        | Request::ConfirmMailbox(_)
        | Request::ConfirmIntro(_)
        | Request::ReserveIntro(_)
        | Request::Challenge(_) => MAX_SMALL_RESPONSE_BYTES,
    }
}

/// What the source prefixes hold of the response budget, and the most one may.
#[derive(Debug)]
struct PrefixShares {
    limit: u64,
    held: Mutex<HashMap<Option<SourcePrefix>, u64>>,
}

impl PrefixShares {
    /// Adds `bytes` to what `source` holds, unless that is over the share.
    fn try_add(self: &Arc<Self>, source: Option<SourcePrefix>, bytes: u64) -> Option<ShareReserve> {
        let mut held = self.held.lock().unwrap_or_else(PoisonError::into_inner);
        let total = held.get(&source).copied().unwrap_or(0).checked_add(bytes)?;
        if total > self.limit {
            return None;
        }
        held.insert(source, total);
        Some(ShareReserve {
            shares: Arc::clone(self),
            source,
            bytes,
        })
    }
}

/// Bytes held against the share of one source prefix; returned on drop. An
/// entry with nothing held is removed, so the table holds the prefixes that
/// have an answer in flight and no others.
struct ShareReserve {
    shares: Arc<PrefixShares>,
    source: Option<SourcePrefix>,
    bytes: u64,
}

impl Drop for ShareReserve {
    fn drop(&mut self) {
        let mut held = self
            .shares
            .held
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let remaining = held
            .get(&self.source)
            .copied()
            .unwrap_or(0)
            .saturating_sub(self.bytes);
        if remaining == 0 {
            held.remove(&self.source);
        } else {
            held.insert(self.source, remaining);
        }
    }
}

/// The reserve of one answer in the global budget and in the share of its
/// prefix. Not `Clone`; both return when this is dropped.
#[derive(Debug)]
pub(super) struct ResponseHold {
    _global: Reserve,
    _share: ShareReserve,
}

impl std::fmt::Debug for ShareReserve {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("ShareReserve")
            .field("bytes", &self.bytes)
            .finish_non_exhaustive()
    }
}

/// The global response budget and the share of each source prefix.
#[derive(Clone, Debug)]
pub(super) struct ResponseBudget {
    global: Arc<ByteBudget>,
    shares: Arc<PrefixShares>,
}

impl ResponseBudget {
    /// The budget of `budgets`: its response bytes and the share of a prefix.
    pub(super) fn new(budgets: &MailboxBudgets) -> Self {
        Self {
            global: ByteBudget::new(budgets.response_bytes()),
            shares: Arc::new(PrefixShares {
                limit: budgets.response_prefix_share_bytes(),
                held: Mutex::new(HashMap::new()),
            }),
        }
    }

    /// Reserves the answer to `request` for a caller at `source`, or `None` when
    /// the global budget or the share of the prefix has no room for it: a
    /// reserve taken from one and refused by the other goes back at once.
    /// Never waits.
    pub(super) fn try_reserve(
        &self,
        source: Option<SourcePrefix>,
        request: &Request,
    ) -> Option<ResponseHold> {
        let bytes = answer_reserve(request);
        let global = self.global.try_acquire(bytes)?;
        let share = self.shares.try_add(source, u64::try_from(bytes).ok()?)?;
        Some(ResponseHold {
            _global: global,
            _share: share,
        })
    }

    /// The bytes of the global budget that are free (tests).
    #[cfg(test)]
    pub(super) fn free(&self) -> u64 {
        self.global.free()
    }

    /// How many source prefixes have an entry in the share table (tests).
    #[cfg(test)]
    pub(super) fn tracked_prefixes(&self) -> usize {
        self.shares
            .held
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .len()
    }

    /// The bytes `source` holds of its share (tests).
    #[cfg(test)]
    pub(super) fn held_by(&self, source: Option<SourcePrefix>) -> u64 {
        self.shares
            .held
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get(&source)
            .copied()
            .unwrap_or(0)
    }
}
