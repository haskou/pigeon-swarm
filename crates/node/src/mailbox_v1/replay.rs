// SPDX-License-Identifier: AGPL-3.0-only
//! The replay rules of a `Put` that depend on time and on what readers
//! confirmed (ADR 0021 sections 2.5 steps 4 and 7, and 2.8): the replay window
//! `W`, and the port that tells the write check a mailbox's confirm floor and
//! its confirmed set.
//!
//! **The confirm itself is not here.** The read-and-confirm protocol is PS-162:
//! it moves the floor and fills the confirmed set. This module holds the read
//! side that the write check needs, so the rules are enforced and tested now.
//! [`NoConfirms`] is what the node uses until PS-162 gives it a persistent
//! implementation: with nothing confirmed, the floor is 0 and the set is empty,
//! which is true because no confirm can happen yet.

use std::{
    collections::{HashMap, HashSet},
    sync::{Mutex, PoisonError},
};

use pigeon_crypto::mailbox_write_proof::BlobDigest;
use pigeon_proto::mailbox::MailboxId;

use crate::store::StoreError;

/// The default replay window `W` in seconds: user decision of 2026-10-24
/// (ADR 0021 Q2, section 2.5 step 4), the upper bound of a read challenge's
/// validity.
pub const DEFAULT_REPLAY_WINDOW_SECS: u64 = 300;

/// The largest accepted `--put-replay-window-secs`: the default itself. A wider
/// window would lengthen the time a proof seen by a gateway can be replayed
/// beyond what the user decided (ADR 0021 Q2).
pub const MAX_REPLAY_WINDOW_SECS: u64 = DEFAULT_REPLAY_WINDOW_SECS;

/// A `--put-replay-window-secs` outside its range.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("--put-replay-window-secs must be 1 to {MAX_REPLAY_WINDOW_SECS}")]
pub struct ReplayWindowError;

/// Why a timestamp is outside the replay window.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TimestampRefusal {
    /// More than `W` ahead of the node's clock (refused everywhere, so no
    /// writer can place a blob above every future floor, ADR 0021 section 2.8).
    TooFarAhead,
    /// More than `W` behind the node's clock, on a request without replica
    /// treatment.
    TooOld,
}

/// The replay window `W` of a node, validated: 1 to 300 seconds.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ReplayWindow {
    millis: u64,
}

impl ReplayWindow {
    /// The window of `secs` seconds.
    ///
    /// # Errors
    /// [`ReplayWindowError`] unless `secs` is 1 to 300.
    pub const fn from_secs(secs: u64) -> Result<Self, ReplayWindowError> {
        if secs == 0 || secs > MAX_REPLAY_WINDOW_SECS {
            return Err(ReplayWindowError);
        }
        Ok(Self {
            millis: secs * 1000,
        })
    }

    /// Checks `timestamp_ms` against the node's clock `now_ms`: refused when
    /// more than `W` in the future and, without replica treatment, when more
    /// than `W` in the past. A timestamp exactly `W` away is accepted.
    ///
    /// # Errors
    /// The side of the window the timestamp is outside of.
    pub const fn check(
        &self,
        now_ms: u64,
        timestamp_ms: u64,
        replica_treatment: bool,
    ) -> Result<(), TimestampRefusal> {
        if timestamp_ms > now_ms.saturating_add(self.millis) {
            return Err(TimestampRefusal::TooFarAhead);
        }
        if !replica_treatment && timestamp_ms < now_ms.saturating_sub(self.millis) {
            return Err(TimestampRefusal::TooOld);
        }
        Ok(())
    }
}

impl Default for ReplayWindow {
    fn default() -> Self {
        Self {
            millis: DEFAULT_REPLAY_WINDOW_SECS * 1000,
        }
    }
}

/// Port: what readers confirmed, as far as the write check needs it (ADR 0021
/// section 2.8).
pub trait ConfirmState: Send + Sync {
    /// The confirm floor of the mailbox, in milliseconds on the writers' scale
    /// (`confirm_ts - 2 W` of the latest confirm); 0 when nothing was
    /// confirmed. A `Put` without replica treatment below it is refused.
    ///
    /// # Errors
    /// [`StoreError`] when the backend fails.
    fn floor_ms(&self, mailbox_id: &MailboxId) -> Result<u64, StoreError>;

    /// Whether the digest is in the mailbox's confirmed set. A `Put` of such a
    /// blob is refused, with or without replica treatment.
    ///
    /// # Errors
    /// [`StoreError`] when the backend fails.
    fn is_confirmed(&self, mailbox_id: &MailboxId, digest: &BlobDigest)
    -> Result<bool, StoreError>;
}

/// The state of a node on which no confirm can happen yet (before PS-162):
/// every floor is 0 and every confirmed set is empty.
#[derive(Debug, Default, Clone, Copy)]
pub struct NoConfirms;

impl ConfirmState for NoConfirms {
    fn floor_ms(&self, _: &MailboxId) -> Result<u64, StoreError> {
        Ok(0)
    }

    fn is_confirmed(&self, _: &MailboxId, _: &BlobDigest) -> Result<bool, StoreError> {
        Ok(false)
    }
}

/// In-memory confirm state, for tests of the write check and for whoever needs
/// a stand-in until PS-162.
#[derive(Debug, Default)]
pub struct MemoryConfirmState {
    inner: Mutex<MemoryConfirms>,
}

#[derive(Debug, Default)]
struct MemoryConfirms {
    floors: HashMap<MailboxId, u64>,
    confirmed: HashSet<(MailboxId, BlobDigest)>,
}

impl MemoryConfirmState {
    /// An empty state.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Records a confirm: the floor moves to `max(floor, floor_ms)` and the
    /// digest joins the confirmed set.
    pub fn confirm(&self, mailbox_id: &MailboxId, floor_ms: u64, digest: BlobDigest) {
        let mut inner = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
        let floor = inner.floors.entry(*mailbox_id).or_insert(0);
        *floor = (*floor).max(floor_ms);
        inner.confirmed.insert((*mailbox_id, digest));
    }
}

impl ConfirmState for MemoryConfirmState {
    fn floor_ms(&self, mailbox_id: &MailboxId) -> Result<u64, StoreError> {
        let inner = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
        Ok(inner.floors.get(mailbox_id).copied().unwrap_or(0))
    }

    fn is_confirmed(
        &self,
        mailbox_id: &MailboxId,
        digest: &BlobDigest,
    ) -> Result<bool, StoreError> {
        let inner = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
        Ok(inner.confirmed.contains(&(*mailbox_id, *digest)))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const NOW: u64 = 1_800_000_000_000;

    fn window() -> ReplayWindow {
        ReplayWindow::from_secs(300).unwrap()
    }

    #[test]
    fn the_window_is_one_to_three_hundred_seconds() {
        assert_eq!(ReplayWindow::from_secs(0), Err(ReplayWindowError));
        assert_eq!(ReplayWindow::from_secs(301), Err(ReplayWindowError));
        assert!(ReplayWindow::from_secs(1).is_ok());
        assert!(ReplayWindow::from_secs(300).is_ok());
        assert_eq!(ReplayWindow::default(), window());
    }

    #[test]
    fn a_timestamp_exactly_the_window_away_is_accepted_on_both_sides() {
        assert_eq!(window().check(NOW, NOW + 300_000, false), Ok(()));
        assert_eq!(window().check(NOW, NOW - 300_000, false), Ok(()));
    }

    #[test]
    fn a_timestamp_a_millisecond_beyond_the_window_is_refused_on_both_sides() {
        assert_eq!(
            window().check(NOW, NOW + 300_001, false),
            Err(TimestampRefusal::TooFarAhead)
        );
        assert_eq!(
            window().check(NOW, NOW - 300_001, false),
            Err(TimestampRefusal::TooOld)
        );
    }

    #[test]
    fn replica_treatment_drops_the_lower_bound_and_keeps_the_upper_one() {
        assert_eq!(window().check(NOW, 0, true), Ok(()));
        assert_eq!(
            window().check(NOW, NOW + 300_001, true),
            Err(TimestampRefusal::TooFarAhead)
        );
    }

    #[test]
    fn a_clock_near_the_epoch_does_not_overflow() {
        assert_eq!(window().check(0, 0, false), Ok(()));
        assert_eq!(window().check(0, 300_000, false), Ok(()));
        assert_eq!(
            window().check(u64::MAX, u64::MAX, false),
            Ok(()),
            "saturating, not wrapping"
        );
    }

    #[test]
    fn the_memory_state_moves_the_floor_up_only_and_remembers_digests() {
        let state = MemoryConfirmState::new();
        let mailbox = MailboxId::new([1; 32]);
        let (seen, unseen) = (BlobDigest::of(b"seen"), BlobDigest::of(b"unseen"));
        assert_eq!(state.floor_ms(&mailbox).unwrap(), 0);
        state.confirm(&mailbox, 500, seen);
        state.confirm(&mailbox, 300, seen);
        assert_eq!(state.floor_ms(&mailbox).unwrap(), 500);
        assert!(state.is_confirmed(&mailbox, &seen).unwrap());
        assert!(!state.is_confirmed(&mailbox, &unseen).unwrap());
        assert!(!state.is_confirmed(&MailboxId::new([2; 32]), &seen).unwrap());
    }
}
