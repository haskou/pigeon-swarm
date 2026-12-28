// SPDX-License-Identifier: AGPL-3.0-only
//! The share of publish requests one source prefix may have in flight (spec 4.5, "Verification
//! limit and its wait queue"). The verification gate is first come, first served, so without a
//! share one prefix could fill its queue. A prefix may have at most [`PublishShares::limit`] in
//! flight, from admission until the loop has taken the answer; one over its share is dropped
//! unanswered before it takes a job slot, a queue place or a permit.
//!
//! The key is the source prefix and nothing else (a client picks its `PeerId` for every
//! connection, ADR 0018 section 3.2); a connection the node dialed is one shared bucket, and a
//! `--peer` has no exemption. A place counts at every level of the source for as long as its
//! job lives (the base prefix, and for a native IPv6 source its `/48` and `/32`: ADR 0014
//! section 2.5.2), so a connection that closes and reopens from the next base prefix of the
//! same `/48` finds the `/48` share still held. The mechanism is types:
//! `PublishShares::admit` turns a request into an [`AdmittedRequest`], the only thing
//! [`DirectoryService::handle`] accepts, and the [`ShareHold`] it returns is kept with the job
//! slot. One map per node, built in [`DirectoryStores`](super::DirectoryStores).
//!
//! [`DirectoryService::handle`]: super::DirectoryService::handle

use std::num::NonZeroUsize;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use pigeon_proto::directory::DirectoryRequest;

use super::Requester;
use crate::config::Config;
#[cfg(test)]
use crate::connection_gate::Level;
use crate::connection_gate::{LevelCaps, SourceKeys, SourceLevels};
use crate::records::verification_gate::VerificationLimitsError;

/// The default of `--max-concurrent-publishes-per-prefix` (spec 4.5): a publisher that works
/// one record after another needs one, and the second leaves room for a retry that overlaps the
/// first. It is clamped to the global limit.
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
    #[error("the global limit of concurrent record verifications is refused")]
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

/// The validated publish share of one source prefix and the global limit of concurrent
/// record verifications it is clamped to: the two values that the caps of every
/// level are derived from (ADR 0014 section 2.5.2).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PublishLimits {
    per_prefix: NonZeroUsize,
    verifications: NonZeroUsize,
}

impl PublishLimits {
    /// The share `per_prefix` (from [`publish_share`], so at most `verifications`) under
    /// the global limit `verifications`.
    #[must_use]
    pub const fn new(per_prefix: NonZeroUsize, verifications: NonZeroUsize) -> Self {
        Self {
            per_prefix,
            verifications,
        }
    }

    /// The limits of the node configured by `config`.
    ///
    /// # Errors
    /// [`PublishShareError`] when the share is zero or above the verification limit, or
    /// the limit itself is refused.
    pub fn of_config(config: &Config) -> Result<Self, PublishShareError> {
        Ok(Self::new(
            config.publish_share()?,
            config.verification_limits()?.limit(),
        ))
    }

    /// What one source may have in flight at each level: the share at its base prefix and
    /// its `/48`, and at its `/32` `min(4 x share, floor(limit / 2))`, never below the share
    /// (ADR 0014 section 2.5.2).
    fn level_caps(&self) -> LevelCaps {
        let count = |places: NonZeroUsize| u64::try_from(places.get()).unwrap_or(u64::MAX);
        LevelCaps::from_share(count(self.per_prefix), Some(count(self.verifications)))
    }
}

/// The publish requests in flight of each source prefix, with the most one
/// prefix may have at each level. Cloning shares the one map of the node.
#[derive(Clone)]
pub struct PublishShares {
    limits: PublishLimits,
    caps: LevelCaps,
    in_flight: Arc<Mutex<SourceLevels<u64>>>,
}

impl PublishShares {
    /// The one map of a node, under `limits`. Only
    /// [`DirectoryStores`](super::DirectoryStores) builds it, from the values
    /// [`publish_share`] validated: a second caller could not make a fresh, empty
    /// share for a service of the same node.
    pub(super) fn new(limits: PublishLimits) -> Self {
        Self {
            limits,
            caps: limits.level_caps(),
            in_flight: Arc::new(Mutex::new(SourceLevels::default())),
        }
    }

    /// The most publish requests one base prefix may have in flight.
    #[must_use]
    pub const fn limit(&self) -> NonZeroUsize {
        self.limits.per_prefix
    }

    /// Admits `request` of `requester`, or `None` when it is a publish and the
    /// requester has the whole share of its base prefix, its `/48` or its `/32` in
    /// flight: the caller drops it unanswered, and nothing is held.
    ///
    /// The `match` has no catch-all arm: a new kind of request is a compile error
    /// here until it is classed. An unreadable request costs no work and takes no
    /// share; the proof of an account takes its own ([`Self::admit_proof`]).
    pub(super) fn admit(
        &self,
        requester: &Requester,
        request: DirectoryRequest,
    ) -> Option<Admitted> {
        let share = match &request {
            DirectoryRequest::PublishRecord { .. }
            | DirectoryRequest::PublishBundle(_)
            | DirectoryRequest::PublishPrekeys(_)
            | DirectoryRequest::PublishHandle { .. } => self.take(requester.source)?,
            DirectoryRequest::FetchRecord { .. }
            | DirectoryRequest::FetchBundle { .. }
            | DirectoryRequest::LookupHandle { .. }
            | DirectoryRequest::SearchHandles { .. }
            | DirectoryRequest::ProveAccess(_)
            | DirectoryRequest::OpenNetwork { .. }
            | DirectoryRequest::UnreadableOpenNetwork(_)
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

    /// The share of the proof of an account, which costs a signature check as a publish
    /// does: `None` as for [`Self::admit`].
    pub(super) fn admit_proof(&self, requester: &Requester) -> Option<ShareHold> {
        self.take(requester.source)
    }

    /// One place of `source` at every level, or `None` when a level has its share in
    /// flight: every level is checked before any is charged.
    fn take(&self, source: Option<SourceKeys>) -> Option<ShareHold> {
        lock(&self.in_flight).try_add(source, &self.caps, 1).ok()?;
        Some(ShareHold {
            place: Some(Arc::new(PublishSlot {
                in_flight: self.in_flight.clone(),
                source,
            })),
        })
    }

    /// How many source prefixes have a publish in flight at the base level. The map
    /// forgets a prefix at zero, so this is what the node holds in memory.
    #[cfg(test)]
    pub(crate) fn prefixes_in_flight(&self) -> usize {
        self.table_sizes()[0]
    }

    /// How many entries the tables of the base prefix, the `/48` and the `/32` hold.
    #[cfg(test)]
    pub(crate) fn table_sizes(&self) -> [usize; 3] {
        lock(&self.in_flight).entries()
    }

    /// The publishes the base prefix of `source` has in flight.
    #[cfg(test)]
    pub(crate) fn in_flight_of(&self, source: Option<SourceKeys>) -> usize {
        self.in_flight_at(source, Level::Base)
    }

    /// The publishes `source` has in flight at `level`.
    #[cfg(test)]
    pub(crate) fn in_flight_at(&self, source: Option<SourceKeys>, level: Level) -> usize {
        let held = lock(&self.in_flight).held_at(source, level);
        usize::try_from(held).unwrap_or(usize::MAX)
    }
}

/// Counts only: a derived `Debug` would print every prefix with a publish in
/// flight, and a prefix is kept out of logs (`SourcePrefix` redacts its own
/// `Debug` for the same reason; spec 4.5, ADR 0014 section 2.7).
impl std::fmt::Debug for PublishShares {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("PublishShares")
            .field("limits", &self.limits)
            .field("in_flight", &*lock(&self.in_flight))
            .finish_non_exhaustive()
    }
}

/// The map under its lock. A holder that panicked left only whole counts, so a
/// poisoned lock is recovered, as the record stores do: the node does not stop
/// admitting publishes because one job panicked.
fn lock(in_flight: &Mutex<SourceLevels<u64>>) -> MutexGuard<'_, SourceLevels<u64>> {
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
    in_flight: Arc<Mutex<SourceLevels<u64>>>,
    source: Option<SourceKeys>,
}

impl Drop for PublishSlot {
    /// Gives the place back at every level it was charged; a prefix with nothing
    /// in flight is not kept, so a table holds at most the prefixes of the jobs
    /// that exist.
    fn drop(&mut self) {
        lock(&self.in_flight).subtract(self.source, 1);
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
