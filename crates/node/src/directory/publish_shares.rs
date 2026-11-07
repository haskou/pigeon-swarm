// SPDX-License-Identifier: AGPL-3.0-only
//! The share of publish requests one source prefix may have in flight (spec
//! 4.5, "Verification limit and its wait queue"; card PS-399, holder
//! SL-HOLD-PS399).
//!
//! **What it bounds.** The global verification gate (PS-397) bounds the
//! signature checks of the whole node, and its wait queue is first come, first
//! served. Without a share, one source prefix could fill that queue with its
//! own publishes and every other prefix would find it full. So a prefix may have
//! at most [`PublishShares::limit`] publish requests in flight, counted from
//! admission until the loop has taken the answer, and a publish over its share
//! is dropped unanswered before it takes a job slot, a place in the queue or a
//! permit.
//!
//! **The key is the source prefix and nothing else.** The `PeerId` of a client
//! is free to choose on every connection (spec decision of 2026-10-30, ADR 0018
//! section 3.2), so a share per peer would be no limit. [`Requester::source`] is
//! the prefix as the connection gate cut it. `None` (a connection the node
//! dialed, or a request that outlived its connection) is one shared bucket, not
//! an exemption, and a configured `--peer` has no exemption either: the
//! exemption of a peer is from the request rate only (spec 4.5).
//!
//! **The mechanism is types.** `PublishShares::admit` (not public API) turns a
//! request into an [`AdmittedRequest`], the only thing
//! [`DirectoryService::handle`] accepts, so no request reaches a store without
//! passing here. The `match` has no catch-all arm, so a new kind of request does
//! not compile until it is classed. The
//! share a publish took comes back as a [`ShareHold`] that the caller keeps for
//! as long as the job lives and drops with the job slot (the unwind of a panic
//! included). The request carries a second handle to the same place, so the place
//! returns when the later of the two drops: a caller that drops the hold early
//! frees nothing while [`DirectoryService::handle`] runs, and one that drops the
//! request early (a panic on the blocking thread) leaves the place to the hold
//! until the answer is taken. There is one map per node: it is built in
//! [`DirectoryStores`](super::DirectoryStores) from the validated value, every
//! service of that node clones the same `Arc`, and [`PublishShares`] has no
//! public constructor.
//!
//! **What counts.** A request in flight, not a signature check: a publish that
//! is answered without a permit (a version at or below the stored one of an
//! identity document or a profile, a byte-identical retry of those, an `INVALID`
//! before the signature) counts against its own prefix until its answer is
//! taken, and never waits for a permit (spec 4.5). A publish that takes a permit
//! (a `STALE` or identical bundle or prekey batch, an `INVALID` at the
//! signature) counts the same way and queues like any other. A fetch and an
//! unreadable request take no share (the unreadable one takes a publish-class job
//! slot, `crate::node`).
//!
//! [`DirectoryService::handle`]: super::DirectoryService::handle

use std::collections::HashMap;
use std::num::NonZeroUsize;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use pigeon_net::directory::DirectoryRequest;

use super::Requester;
use crate::connection_gate::SourcePrefix;
use crate::records::verification_gate::VerificationLimitsError;

/// The default of `--max-concurrent-publishes-per-prefix` (security-lead pick
/// under the user rule of 2026-11-04, most security; spec 4.5): a publisher that
/// works one record after another needs one, and the second leaves room for a
/// retry that overlaps the first. It is clamped to the global limit.
pub const DEFAULT_PUBLISHES_PER_PREFIX: usize = 2;

/// Why `--max-concurrent-publishes-per-prefix` is refused at start-up.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub enum PublishShareError {
    /// The share is zero: no publish of any prefix could ever be admitted.
    #[error("--max-concurrent-publishes-per-prefix must be at least 1")]
    Zero,
    /// The share exceeds the global limit, so it would limit nothing.
    #[error(
        "--max-concurrent-publishes-per-prefix must not exceed --max-concurrent-record-verifications ({limit})"
    )]
    AboveLimit {
        /// The global limit of concurrent record verifications.
        limit: usize,
    },
    /// The global limit the share is checked against is itself refused.
    #[error("{0}")]
    Limits(#[from] VerificationLimitsError),
}

/// The share of publishes per source prefix, validated against the global limit
/// of concurrent record verifications.
///
/// `requested` is the flag, or `None` when it is not given: then the share is
/// [`DEFAULT_PUBLISHES_PER_PREFIX`], or the global limit when that is smaller (a
/// node with one verification place gets a share of one, not a refusal). A value
/// that is given is refused when it is zero or above `global_limit`.
///
/// # Errors
/// [`PublishShareError::Zero`] and [`PublishShareError::AboveLimit`].
pub fn publish_share(
    requested: Option<u32>,
    global_limit: NonZeroUsize,
) -> Result<NonZeroUsize, PublishShareError> {
    let Some(requested) = requested else {
        let clamped = DEFAULT_PUBLISHES_PER_PREFIX.min(global_limit.get());
        return Ok(NonZeroUsize::new(clamped).unwrap_or(global_limit));
    };
    let requested = usize::try_from(requested).unwrap_or(usize::MAX);
    let share = NonZeroUsize::new(requested).ok_or(PublishShareError::Zero)?;
    if share > global_limit {
        return Err(PublishShareError::AboveLimit {
            limit: global_limit.get(),
        });
    }
    Ok(share)
}

/// The publish requests in flight of each source prefix, with the most one
/// prefix may have. Cloning shares the one map of the node.
#[derive(Clone)]
pub struct PublishShares {
    limit: NonZeroUsize,
    in_flight: Arc<Mutex<HashMap<Option<SourcePrefix>, usize>>>,
}

impl PublishShares {
    /// The one map of a node, with `limit` publishes per prefix. Only
    /// [`DirectoryStores`](super::DirectoryStores) builds it, from the value
    /// [`publish_share`] validated: a second caller could not make a fresh, empty
    /// share for a service of the same node.
    pub(super) fn new(limit: NonZeroUsize) -> Self {
        Self {
            limit,
            in_flight: Arc::new(Mutex::new(HashMap::new())),
        }
    }

    /// The most publish requests one source prefix may have in flight.
    #[must_use]
    pub const fn limit(&self) -> NonZeroUsize {
        self.limit
    }

    /// Admits `request` of `requester`, or `None` when it is a publish and the
    /// source prefix of the requester has its whole share in flight: the caller
    /// drops it unanswered, and nothing is held.
    ///
    /// The `match` has no catch-all arm: a new kind of request is a compile error
    /// here until it is classed. An unreadable request costs no work and takes no
    /// share.
    pub(super) fn admit(
        &self,
        requester: &Requester,
        request: DirectoryRequest,
    ) -> Option<Admitted> {
        let share = match &request {
            DirectoryRequest::PublishRecord { .. }
            | DirectoryRequest::PublishBundle(_)
            | DirectoryRequest::PublishPrekeys(_) => self.take(requester.source)?,
            DirectoryRequest::FetchRecord { .. }
            | DirectoryRequest::FetchBundle { .. }
            | DirectoryRequest::Unreadable(_) => ShareHold { place: None },
        };
        // The request carries a second handle to the same counted place, so the
        // place returns when the later of the two drops: a caller that drops
        // `share` at once frees nothing while the request is being handled.
        let hold = share.second_handle();
        Some(Admitted {
            request: AdmittedRequest { request, hold },
            share,
        })
    }

    /// One place of `source`, or `None` when its share is in flight.
    fn take(&self, source: Option<SourcePrefix>) -> Option<ShareHold> {
        let mut in_flight = lock(&self.in_flight);
        let count = in_flight.entry(source).or_insert(0);
        if *count >= self.limit.get() {
            // A prefix that was just inserted has a count of zero and never
            // reaches this arm, so no empty entry is left behind.
            return None;
        }
        *count += 1;
        drop(in_flight);
        Some(ShareHold {
            place: Some(Arc::new(PublishSlot {
                in_flight: self.in_flight.clone(),
                source,
            })),
        })
    }

    /// How many source prefixes have a publish in flight. The map forgets a prefix
    /// at zero, so this is what the node holds in memory.
    #[cfg(test)]
    pub(crate) fn prefixes_in_flight(&self) -> usize {
        lock(&self.in_flight).len()
    }

    /// The publishes `source` has in flight.
    #[cfg(test)]
    pub(crate) fn in_flight_of(&self, source: Option<SourcePrefix>) -> usize {
        lock(&self.in_flight).get(&source).copied().unwrap_or(0)
    }
}

/// Counts only: a derived `Debug` would print every prefix with a publish in
/// flight, and a prefix is kept out of logs (`SourcePrefix` redacts its own
/// `Debug` for the same reason; spec 4.5, ADR 0014 section 2.7).
impl std::fmt::Debug for PublishShares {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let in_flight = lock(&self.in_flight);
        formatter
            .debug_struct("PublishShares")
            .field("limit", &self.limit)
            .field("prefixes_in_flight", &in_flight.len())
            .finish_non_exhaustive()
    }
}

/// The map under its lock. A holder that panicked left only whole counts, so a
/// poisoned lock is recovered, as the record stores do: the node does not stop
/// admitting publishes because one job panicked.
fn lock(
    in_flight: &Mutex<HashMap<Option<SourcePrefix>, usize>>,
) -> MutexGuard<'_, HashMap<Option<SourcePrefix>, usize>> {
    in_flight.lock().unwrap_or_else(PoisonError::into_inner)
}

/// A request that passed `PublishShares::admit` (not public API), with what it
/// took.
#[derive(Debug)]
pub struct Admitted {
    /// The request: the only value [`DirectoryService::handle`] takes.
    ///
    /// [`DirectoryService::handle`]: super::DirectoryService::handle
    pub request: AdmittedRequest,
    /// The share the request holds. Keep it until the loop has taken the answer
    /// and drop it with the job slot. Dropping it earlier frees nothing while the
    /// request is being handled: [`AdmittedRequest`] holds the same place.
    pub share: ShareHold,
}

/// A directory request that was admitted. Private field, built only by
/// `PublishShares::admit` (not public API): a request that did not pass there
/// cannot be handled.
pub struct AdmittedRequest {
    request: DirectoryRequest,
    /// A second handle to the place of the publish, so that
    /// [`DirectoryService::handle`] holds it for its whole body by type.
    ///
    /// [`DirectoryService::handle`]: super::DirectoryService::handle
    hold: ShareHold,
}

impl AdmittedRequest {
    /// The request and the hold of its place, for [`DirectoryService::handle`],
    /// which is in the parent module and keeps the hold until it returns.
    ///
    /// [`DirectoryService::handle`]: super::DirectoryService::handle
    pub(super) fn into_parts(self) -> (DirectoryRequest, ShareHold) {
        (self.request, self.hold)
    }
}

/// No bytes of the request: it can hold a record or a key.
impl std::fmt::Debug for AdmittedRequest {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("AdmittedRequest")
            .finish_non_exhaustive()
    }
}

/// The place a publish holds in the share of its source prefix, or nothing for
/// a request that takes none. The place returns when the last handle to it is
/// dropped (the [`AdmittedRequest`] holds the other), on an unwind too.
#[derive(Debug)]
pub struct ShareHold {
    /// The counted place; the drop of the last handle is the release.
    place: Option<Arc<PublishSlot>>,
}

impl ShareHold {
    /// Another handle to the same place. Private: only admission makes one.
    fn second_handle(&self) -> Self {
        Self {
            place: self.place.clone(),
        }
    }
}

/// One counted place of one source prefix.
struct PublishSlot {
    in_flight: Arc<Mutex<HashMap<Option<SourcePrefix>, usize>>>,
    source: Option<SourcePrefix>,
}

impl Drop for PublishSlot {
    fn drop(&mut self) {
        let mut in_flight = lock(&self.in_flight);
        if let Some(count) = in_flight.get_mut(&self.source) {
            *count = count.saturating_sub(1);
            if *count == 0 {
                // A prefix with nothing in flight is not kept: the map holds at
                // most the prefixes of the jobs that exist.
                in_flight.remove(&self.source);
            }
        }
    }
}

/// No prefix, as for [`PublishShares`].
impl std::fmt::Debug for PublishSlot {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("PublishSlot")
            .finish_non_exhaustive()
    }
}

#[cfg(test)]
mod tests;
