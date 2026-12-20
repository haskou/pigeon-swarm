// SPDX-License-Identifier: AGPL-3.0-only
//! The test dials of a full cache (networks design section 4.3.1
//! item 1): at most ten pending, each holding the newcomer that waits for the
//! answer. The dial itself, pinned to the candidate's `PeerId` and bounded by
//! the handshake timeout, is made by the caller; [`TestDials::expired`] names
//! the ones that outlived that timeout.

use libp2p::PeerId;

use super::entry::CacheEntry;

/// The most test dials pending at once.
const MAX_PENDING: usize = 10;

/// How long after a success an entry is kept without a test dial.
const KEEP_AFTER_SUCCESS_MS: u64 = 4 * 3_600_000;

/// The result of a test dial.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TestDialOutcome {
    /// The candidate authenticated: it stays and the newcomer is dropped.
    Answered,
    /// The candidate did not answer in time: the newcomer takes its place.
    Failed,
}

/// A test dial in flight.
pub(super) struct PendingTest {
    pub(super) candidate: PeerId,
    pub(super) newcomer: CacheEntry,
    started_ms: u64,
}

impl PendingTest {
    /// When the test dial started.
    pub(super) fn started_ms(&self) -> u64 {
        self.started_ms
    }
}

/// The pending test dials of one cache.
#[derive(Default)]
pub(super) struct TestDials(Vec<PendingTest>);

impl TestDials {
    /// Whether `candidate`, last successful at `last_success_ms`, may be test
    /// dialled at `now_ms`: it has no success in the last 4 hours, no test dial
    /// of it is pending, and fewer than ten are.
    pub(super) fn may_start(&self, candidate: PeerId, last_success_ms: u64, now_ms: u64) -> bool {
        now_ms.saturating_sub(last_success_ms) >= KEEP_AFTER_SUCCESS_MS
            && self.0.len() < MAX_PENDING
            && self.0.iter().all(|pending| pending.candidate != candidate)
    }

    /// Records the test dial of `candidate` for `newcomer`.
    pub(super) fn start(&mut self, candidate: PeerId, newcomer: CacheEntry, now_ms: u64) {
        self.0.push(PendingTest {
            candidate,
            newcomer,
            started_ms: now_ms,
        });
    }

    /// Takes the pending test dial of `candidate`, when there is one.
    pub(super) fn finish(&mut self, candidate: PeerId) -> Option<PendingTest> {
        let position = self
            .0
            .iter()
            .position(|pending| pending.candidate == candidate)?;
        Some(self.0.remove(position))
    }

    /// The candidates whose test dial started `timeout_ms` or more before
    /// `now_ms`.
    pub(super) fn expired(&self, now_ms: u64, timeout_ms: u64) -> Vec<PeerId> {
        self.0
            .iter()
            .filter(|pending| now_ms.saturating_sub(pending.started_ms) >= timeout_ms)
            .map(|pending| pending.candidate)
            .collect()
    }
}
