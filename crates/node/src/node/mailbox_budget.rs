// SPDX-License-Identifier: AGPL-3.0-only
//! The response budget of `/pigeon/mailbox/1` (ADR 0021 section 2.14): how
//! many bytes of answers the node holds at once, in all and for each source
//! prefix.
//!
//! An answer is reserved **on the loop, after the class slot and before the job
//! is spawned**, for the largest answer of the kind of request ([`answer_reserve`]),
//! from the global budget and from the share of the source prefix of the caller,
//! both or neither (the ledger is [`super::response_budget`], the one both
//! protocols use). A request that finds no room is answered `INTERNAL`, nothing
//! is spawned and nothing stays reserved.

use pigeon_proto::mailbox_v1::{
    Request,
    limits::{
        MAX_FETCH_LINKING_BUNDLE_RESPONSE_BYTES, MAX_RESPONSE_BYTES, MAX_SMALL_RESPONSE_BYTES,
    },
};

pub(super) use super::response_budget::ResponseHold;
use super::response_budget::SharedBudget;
use crate::{config::MailboxBudgets, connection_gate::SourceKeys};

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

/// The global response budget and the share of each source prefix.
#[derive(Clone, Debug)]
pub(super) struct ResponseBudget(SharedBudget);

impl ResponseBudget {
    /// The budget of `budgets`: its response bytes and the share of a prefix.
    pub(super) fn new(budgets: &MailboxBudgets) -> Self {
        Self(SharedBudget::new(
            budgets.response_bytes(),
            budgets.response_prefix_share_bytes(),
        ))
    }

    /// Reserves the answer to `request` for a caller at `source`, or `None` when
    /// the global budget or the share of the prefix has no room for it: a
    /// reserve taken from one and refused by the other goes back at once.
    /// Never waits.
    pub(super) fn try_reserve(
        &self,
        source: Option<SourceKeys>,
        request: &Request,
    ) -> Option<ResponseHold> {
        self.0.try_reserve(source, answer_reserve(request))
    }

    /// The bytes of the global budget that are free (tests).
    #[cfg(test)]
    pub(super) fn free(&self) -> u64 {
        self.0.free()
    }

    /// How many source prefixes have an entry in the base share table (tests).
    #[cfg(test)]
    pub(super) fn tracked_prefixes(&self) -> usize {
        self.0.tracked_prefixes()
    }

    /// How many entries the share tables of the base prefix, the `/48` and the `/32` hold
    /// (tests).
    #[cfg(test)]
    pub(super) fn table_sizes(&self) -> [usize; 3] {
        self.0.table_sizes()
    }

    /// The bytes the base prefix of `source` holds of its share (tests).
    #[cfg(test)]
    pub(super) fn held_by(&self, source: Option<SourceKeys>) -> u64 {
        self.0.held_by(source)
    }
}
