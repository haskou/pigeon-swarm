// SPDX-License-Identifier: AGPL-3.0-only
//! The response budget of `/pigeon/directory/0` (ADR 0021 section 2.14): how
//! many bytes of directory answers the node holds at once, in all and for each
//! source prefix.
//!
//! The same ledger as the mailbox ([`super::response_budget`]), with what an
//! answer weighs ([`answer_reserve`]): an answer is reserved **on the loop,
//! after the job slot and before the job is spawned**, from the global budget
//! and from the share of the source prefix of the caller, both or neither, and
//! held until the write of the answer ends. A request that finds no room is
//! dropped unanswered (no wire change, as for a full job class), nothing is
//! spawned and nothing stays reserved.

use pigeon_proto::directory::DirectoryRequest;
use pigeon_proto::directory::limits::{
    MAX_DIRECTORY_MESSAGE_BYTES, MAX_FETCH_BUNDLE_RESPONSE_BYTES, MAX_SMALL_RESPONSE_BYTES,
};

use super::response_budget::{ResponseHold, SharedBudget};
use crate::{config::DirectoryBudgets, connection_gate::SourcePrefix};

/// The most bytes the answer to `request` may be: the cap of the response kind
/// that the request can get (ADR 0014 section 2.8, `pigeon_proto::directory::response_cap`).
/// The `match` has no catch-all arm, so a new kind of request does not compile
/// until it has an answer size: a kind that reserved too little would hold more
/// memory than its budget says.
pub(super) const fn answer_reserve(request: &DirectoryRequest) -> usize {
    match request {
        // A record, at most the cap of a message.
        DirectoryRequest::FetchRecord { .. } => MAX_DIRECTORY_MESSAGE_BYTES,
        // A bundle and one one-time prekey.
        DirectoryRequest::FetchBundle { .. } => MAX_FETCH_BUNDLE_RESPONSE_BYTES,
        // A version, two counts or an error code, and the `INVALID` of a message
        // that is not a request.
        DirectoryRequest::PublishRecord { .. }
        | DirectoryRequest::PublishBundle(_)
        | DirectoryRequest::PublishPrekeys(_)
        | DirectoryRequest::Unreadable(_) => MAX_SMALL_RESPONSE_BYTES,
    }
}

/// The global response budget of the directory and the share of each source
/// prefix.
#[derive(Clone, Debug)]
pub(super) struct DirectoryResponseBudget(SharedBudget);

impl DirectoryResponseBudget {
    /// The budget of `budgets`: its response bytes and the share of a prefix.
    pub(super) fn new(budgets: &DirectoryBudgets) -> Self {
        Self(SharedBudget::new(
            budgets.response_bytes(),
            budgets.response_prefix_share_bytes(),
        ))
    }

    /// Reserves `answer_bytes`, the [`answer_reserve`] of a request, for a caller
    /// at `source`, or `None` when the global budget or the share of the prefix
    /// has no room for it: a reserve taken from one and refused by the other goes
    /// back at once. Never waits.
    pub(super) fn try_reserve(
        &self,
        source: Option<SourcePrefix>,
        answer_bytes: usize,
    ) -> Option<ResponseHold> {
        self.0.try_reserve(source, answer_bytes)
    }

    /// The bytes of the global budget that are free (tests).
    #[cfg(test)]
    pub(super) fn free(&self) -> u64 {
        self.0.free()
    }

    /// How many source prefixes have an entry in the share table (tests).
    #[cfg(test)]
    pub(super) fn tracked_prefixes(&self) -> usize {
        self.0.tracked_prefixes()
    }

    /// The bytes `source` holds of its share (tests).
    #[cfg(test)]
    pub(super) fn held_by(&self, source: Option<SourcePrefix>) -> u64 {
        self.0.held_by(source)
    }
}
