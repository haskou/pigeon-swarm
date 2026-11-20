// SPDX-License-Identifier: AGPL-3.0-only
//! The replay rules of a `Put` and of a `ConfirmMailbox` that depend on time
//! and on what readers confirmed (ADR 0021 sections 2.5 steps 4 and 7, and
//! 2.8): the replay window `W`, the confirm floor `confirm_ts - 2 W`, the
//! retention of a confirmed digest `max(3 W, H)` and the port that keeps the
//! floor and the confirmed set of each mailbox.
//!
//! **Retention is keyed on the signed `confirm_ts`**, never on the node's clock
//! at the time the confirm arrived: a confirm replayed after its rows were
//! pruned is expired on arrival and inserts nothing, so a replay stays
//! idempotent (ADR 0021 section 2.8) and cannot refill a mailbox's byte cap
//! to evict newer rows.
//!
//! The node's persistent state is the `SQLite` store (`store::sqlite::confirm`);
//! [`MemoryConfirmState`] serves the tests of the write check.

use std::{
    collections::HashMap,
    sync::{Mutex, PoisonError},
    time::UNIX_EPOCH,
};

use pigeon_crypto::{clock::Clock, mailbox_write_proof::BlobDigest};
use pigeon_proto::{mailbox_id::MailboxId, mailbox_v1::MailboxBlobDigests};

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

/// The repair horizon `H` in milliseconds: how long a confirmed digest is kept
/// after its confirm, 7 days (ADR 0021 section 2.8, user decision 2026-10-24,
/// Q8, until the swarm card fixes its repair period). A constant, not a node
/// setting (holder SL-HOLD-PS162, D4).
pub const CONFIRM_REPAIR_HORIZON_MS: u64 = 7 * 24 * 60 * 60 * 1000;

/// The bytes one entry of a confirmed set counts against the byte cap of its
/// mailbox and the node total: the 32-byte digest and the 8-byte `confirm_ts`
/// (ADR 0021 section 2.8, "Bounds": about 40 bytes per confirmed blob; holder
/// SL-HOLD-PS162, D4).
pub const CONFIRMED_ENTRY_BYTES: u64 = 40;

/// The node's time in milliseconds since the Unix epoch, read once per
/// request. A clock before the epoch reads 0, which refuses every timestamp as
/// too far ahead (fail closed).
pub(crate) fn node_time_ms(clock: &dyn Clock) -> u64 {
    let since_epoch = clock.now().duration_since(UNIX_EPOCH).unwrap_or_default();
    u64::try_from(since_epoch.as_millis()).unwrap_or(u64::MAX)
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
        if self.is_too_far_ahead(now_ms, timestamp_ms) {
            return Err(TimestampRefusal::TooFarAhead);
        }
        if !replica_treatment && timestamp_ms < now_ms.saturating_sub(self.millis) {
            return Err(TimestampRefusal::TooOld);
        }
        Ok(())
    }
}

impl ReplayWindow {
    /// Whether `timestamp_ms` is more than `W` ahead of the node's clock
    /// `now_ms`: the upper bound of the window, which a `Put` and a
    /// `ConfirmMailbox` both have. A confirm has no lower bound (ADR 0021
    /// section 2.8): a late one from a replica must still apply.
    #[must_use]
    pub const fn is_too_far_ahead(&self, now_ms: u64, timestamp_ms: u64) -> bool {
        timestamp_ms > now_ms.saturating_add(self.millis)
    }

    /// The floor a confirm at `confirm_ts_ms` moves its mailbox to,
    /// `confirm_ts - 2 W` (ADR 0021 section 2.8). It saturates at 0, so a
    /// confirm timestamp below `2 W` never wraps to a floor above every
    /// timestamp.
    #[must_use]
    pub const fn confirm_floor_ms(&self, confirm_ts_ms: u64) -> u64 {
        confirm_ts_ms.saturating_sub(self.millis.saturating_mul(2))
    }

    /// How long a confirmed digest is kept after its `confirm_ts`:
    /// `max(3 W, H)` (ADR 0021 section 2.8, "Bounds").
    #[must_use]
    pub const fn confirm_retention_ms(&self) -> u64 {
        let three_windows = self.millis.saturating_mul(3);
        if three_windows > CONFIRM_REPAIR_HORIZON_MS {
            three_windows
        } else {
            CONFIRM_REPAIR_HORIZON_MS
        }
    }

    /// The retention rule of the confirmed set at the node's time `now_ms`.
    #[must_use]
    pub const fn horizon_at(&self, now_ms: u64) -> ConfirmHorizon {
        ConfirmHorizon {
            now_ms,
            retention_ms: self.confirm_retention_ms(),
        }
    }
}

/// Which confirmed digests still count at one moment: an entry made by a
/// confirm at `confirm_ts` is kept while `confirm_ts + retention > now`
/// (ADR 0021 section 2.8). An entry past it counts as absent, even before
/// it is pruned.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ConfirmHorizon {
    now_ms: u64,
    retention_ms: u64,
}

impl ConfirmHorizon {
    /// A rule under which every entry counts, however old: the strictest
    /// reading, for a caller that has no clock.
    #[must_use]
    pub const fn keeping_every_entry() -> Self {
        Self {
            now_ms: 0,
            retention_ms: u64::MAX,
        }
    }

    /// Whether an entry of a confirm at `confirm_ts_ms` still counts.
    #[must_use]
    pub const fn keeps(&self, confirm_ts_ms: u64) -> bool {
        confirm_ts_ms.saturating_add(self.retention_ms) > self.now_ms
    }

    /// The latest `confirm_ts` whose entries no longer count, or `None` when
    /// every entry still counts (a clock earlier than the retention).
    #[must_use]
    pub const fn expired_up_to(&self) -> Option<u64> {
        self.now_ms.checked_sub(self.retention_ms)
    }
}

/// A `ConfirmMailbox` whose signature verified against the mailbox key of
/// the registration (ADR 0021 sections 2.8 and 2.11): what a [`ConfirmState`]
/// applies. Only the confirm check of this crate makes one, after the verify.
#[derive(Debug, Clone, Copy)]
pub struct VerifiedConfirm<'a> {
    mailbox_id: &'a MailboxId,
    confirm_ts_ms: u64,
    floor_ms: u64,
    digests: &'a MailboxBlobDigests,
    horizon: ConfirmHorizon,
}

impl<'a> VerifiedConfirm<'a> {
    /// The confirm of `digests` in `mailbox_id` at `confirm_ts_ms`, verified
    /// by the caller, with the rules of `window` at the node's time `now_ms`.
    pub(crate) const fn new(
        mailbox_id: &'a MailboxId,
        confirm_ts_ms: u64,
        digests: &'a MailboxBlobDigests,
        window: ReplayWindow,
        now_ms: u64,
    ) -> Self {
        Self {
            mailbox_id,
            confirm_ts_ms,
            floor_ms: window.confirm_floor_ms(confirm_ts_ms),
            digests,
            horizon: window.horizon_at(now_ms),
        }
    }

    /// The mailbox the confirm is for.
    #[must_use]
    pub const fn mailbox_id(&self) -> &'a MailboxId {
        self.mailbox_id
    }

    /// The signed time of the confirm, on the reader's clock.
    #[must_use]
    pub const fn confirm_ts_ms(&self) -> u64 {
        self.confirm_ts_ms
    }

    /// The floor the confirm moves the mailbox to, if it is higher.
    #[must_use]
    pub const fn floor_ms(&self) -> u64 {
        self.floor_ms
    }

    /// The confirmed digests: 1 to 64, strictly ascending.
    #[must_use]
    pub const fn digests(&self) -> &'a MailboxBlobDigests {
        self.digests
    }

    /// The retention rule at the node's time of the confirm.
    #[must_use]
    pub const fn horizon(&self) -> ConfirmHorizon {
        self.horizon
    }

    /// Whether the entries of this confirm are kept at all: a confirm older
    /// than the retention when it arrives inserts nothing (its floor and its
    /// deletes still apply).
    #[must_use]
    pub const fn is_kept(&self) -> bool {
        self.horizon.keeps(self.confirm_ts_ms)
    }
}

impl Default for ReplayWindow {
    fn default() -> Self {
        Self {
            millis: DEFAULT_REPLAY_WINDOW_SECS * 1000,
        }
    }
}

/// Port: what readers confirmed (ADR 0021 section 2.8): the floor and the
/// confirmed set of each mailbox, read by the write check and changed by a
/// verified confirm.
pub trait ConfirmState: Send + Sync {
    /// The confirm floor of the mailbox, in milliseconds on the writers' scale
    /// (`confirm_ts - 2 W` of the highest confirm); 0 when nothing was
    /// confirmed. A `Put` without replica treatment below it is refused,
    /// unless its digest is in the confirmed set.
    ///
    /// # Errors
    /// [`StoreError`] when the backend fails.
    fn floor_ms(&self, mailbox_id: &MailboxId) -> Result<u64, StoreError>;

    /// Whether the digest is in the mailbox's confirmed set and still kept
    /// under `horizon`. A `Put` of such a blob is answered as applied and
    /// stores nothing, with or without replica treatment.
    ///
    /// # Errors
    /// [`StoreError`] when the backend fails.
    fn is_confirmed(
        &self,
        mailbox_id: &MailboxId,
        digest: &BlobDigest,
        horizon: ConfirmHorizon,
    ) -> Result<bool, StoreError>;

    /// Applies a verified confirm: the floor rises to `max(floor, floor of
    /// the confirm)`, the named blobs of this mailbox are deleted and the
    /// digests join the set, as one step. A confirm that changes nothing (a
    /// replay) writes nothing.
    ///
    /// # Errors
    /// [`StoreError`] when the backend fails; nothing was changed.
    fn apply(&self, confirm: &VerifiedConfirm<'_>) -> Result<(), StoreError>;
}

/// The state of a node on which nothing is ever confirmed: every floor is 0
/// and every confirmed set is empty. Only the unit tests of this crate have
/// it: a node that cannot delete a confirmed blob is not a product state
/// (ADR 0021 section 2.8, audit A02).
#[cfg(test)]
#[derive(Debug, Default, Clone, Copy)]
pub struct NoConfirms;

#[cfg(test)]
impl ConfirmState for NoConfirms {
    fn floor_ms(&self, _: &MailboxId) -> Result<u64, StoreError> {
        Ok(0)
    }

    fn is_confirmed(
        &self,
        _: &MailboxId,
        _: &BlobDigest,
        _: ConfirmHorizon,
    ) -> Result<bool, StoreError> {
        Ok(false)
    }

    fn apply(&self, _: &VerifiedConfirm<'_>) -> Result<(), StoreError> {
        Ok(())
    }
}

/// In-memory confirm state, for the tests of the write check and of the
/// confirm check. It keeps the floor and the set and deletes no blob (it is not
/// a blob store); the set has no cap.
#[derive(Debug, Default)]
pub struct MemoryConfirmState {
    inner: Mutex<MemoryConfirms>,
}

#[derive(Debug, Default)]
struct MemoryConfirms {
    floors: HashMap<MailboxId, u64>,
    /// The `confirm_ts` of each entry; `None` for an entry kept for good.
    confirmed: HashMap<(MailboxId, [u8; 32]), Option<u64>>,
}

impl MemoryConfirms {
    fn raise_floor(&mut self, mailbox_id: &MailboxId, floor_ms: u64) {
        let floor = self.floors.entry(*mailbox_id).or_insert(0);
        *floor = (*floor).max(floor_ms);
    }
}

impl MemoryConfirmState {
    /// An empty state.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Records a confirm without a time: the floor moves to
    /// `max(floor, floor_ms)` and the digest joins the confirmed set for
    /// good (no horizon).
    pub fn confirm(&self, mailbox_id: &MailboxId, floor_ms: u64, digest: BlobDigest) {
        let mut inner = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
        inner.raise_floor(mailbox_id, floor_ms);
        inner
            .confirmed
            .insert((*mailbox_id, *digest.as_bytes()), None);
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
        horizon: ConfirmHorizon,
    ) -> Result<bool, StoreError> {
        let inner = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
        Ok(inner
            .confirmed
            .get(&(*mailbox_id, *digest.as_bytes()))
            .is_some_and(|confirm_ts| confirm_ts.is_none_or(|ts| horizon.keeps(ts))))
    }

    fn apply(&self, confirm: &VerifiedConfirm<'_>) -> Result<(), StoreError> {
        let mut inner = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
        inner.raise_floor(confirm.mailbox_id(), confirm.floor_ms());
        if confirm.is_kept() {
            for digest in confirm.digests().as_slice() {
                inner
                    .confirmed
                    .entry((*confirm.mailbox_id(), *digest.as_bytes()))
                    .or_insert(Some(confirm.confirm_ts_ms()));
            }
        }
        Ok(())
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
        let horizon = window().horizon_at(NOW);
        assert_eq!(state.floor_ms(&mailbox).unwrap(), 0);
        state.confirm(&mailbox, 500, seen);
        state.confirm(&mailbox, 300, seen);
        assert_eq!(state.floor_ms(&mailbox).unwrap(), 500);
        assert!(state.is_confirmed(&mailbox, &seen, horizon).unwrap());
        assert!(!state.is_confirmed(&mailbox, &unseen, horizon).unwrap());
        assert!(
            !state
                .is_confirmed(&MailboxId::new([2; 32]), &seen, horizon)
                .unwrap()
        );
    }

    #[test]
    fn the_floor_of_a_confirm_is_its_time_minus_two_windows() {
        assert_eq!(window().confirm_floor_ms(NOW), NOW - 600_000);
        assert_eq!(window().confirm_floor_ms(600_000), 0);
    }

    #[test]
    fn the_floor_subtraction_saturates_for_a_confirm_ts_below_2w() {
        for confirm_ts in [0, 1, 599_999] {
            assert_eq!(window().confirm_floor_ms(confirm_ts), 0, "{confirm_ts}");
        }
    }

    #[test]
    fn a_confirm_is_refused_only_beyond_now_plus_w() {
        assert!(!window().is_too_far_ahead(NOW, NOW + 300_000));
        assert!(window().is_too_far_ahead(NOW, NOW + 300_001));
        // No lower bound: a late confirm from a replica still applies.
        assert!(!window().is_too_far_ahead(NOW, 0));
    }

    #[test]
    fn a_confirmed_digest_is_kept_for_the_larger_of_three_windows_and_h() {
        assert_eq!(window().confirm_retention_ms(), CONFIRM_REPAIR_HORIZON_MS);
        let horizon = window().horizon_at(NOW);
        let edge = NOW - CONFIRM_REPAIR_HORIZON_MS;
        assert!(horizon.keeps(edge + 1));
        assert!(!horizon.keeps(edge), "expires at confirm_ts + H <= now");
        assert_eq!(horizon.expired_up_to(), Some(edge));
        // A clock earlier than the retention expires nothing.
        assert_eq!(window().horizon_at(5).expired_up_to(), None);
        assert!(window().horizon_at(5).keeps(0));
    }

    #[test]
    fn the_repair_horizon_is_seven_days() {
        // The spec value H = 7 days (spec 2.8, ADR 0021 2.8 "Bounds"), written
        // out: every other test derives from the constant, so none of them
        // notices a changed H. A short H would let a lagging replica store a
        // confirmed (deleted) blob again.
        assert_eq!(CONFIRM_REPAIR_HORIZON_MS, 604_800_000);
        assert_eq!(window().confirm_retention_ms(), 604_800_000);
        let horizon = window().horizon_at(NOW);
        assert!(horizon.keeps(NOW - 604_800_000 + 1));
        assert!(!horizon.keeps(NOW - 604_800_000));
    }

    #[test]
    fn the_retention_is_three_windows_when_three_windows_exceed_h() {
        // `from_secs` cannot build a window this wide (W is at most 300 s), so
        // the maximum rule is pinned on the field: 3 W = 3 H beats H.
        let wide = ReplayWindow {
            millis: CONFIRM_REPAIR_HORIZON_MS,
        };
        assert_eq!(wide.confirm_retention_ms(), 3 * CONFIRM_REPAIR_HORIZON_MS);
        // The tie 3 W == H returns H either way, and a window below the tie
        // returns H: the value is the same, so this is a probe, not a killer.
        let tie = ReplayWindow {
            millis: CONFIRM_REPAIR_HORIZON_MS / 3,
        };
        assert_eq!(tie.confirm_retention_ms(), CONFIRM_REPAIR_HORIZON_MS);
    }

    #[test]
    fn the_memory_state_keys_retention_on_the_signed_confirm_time() {
        let state = MemoryConfirmState::new();
        let mailbox = MailboxId::new([1; 32]);
        let digests =
            MailboxBlobDigests::new(vec![pigeon_proto::mailbox_v1::MailboxBlobDigest::new(
                *BlobDigest::of(b"x").as_bytes(),
            )])
            .unwrap();
        let old = NOW - CONFIRM_REPAIR_HORIZON_MS;
        // A confirm that is older than the retention when it arrives keeps no
        // entry, but still moves the floor.
        state
            .apply(&VerifiedConfirm::new(
                &mailbox,
                old,
                &digests,
                window(),
                NOW,
            ))
            .unwrap();
        let horizon = window().horizon_at(NOW);
        assert!(
            !state
                .is_confirmed(&mailbox, &BlobDigest::of(b"x"), horizon)
                .unwrap()
        );
        assert_eq!(state.floor_ms(&mailbox).unwrap(), old - 600_000);
        state
            .apply(&VerifiedConfirm::new(
                &mailbox,
                NOW,
                &digests,
                window(),
                NOW,
            ))
            .unwrap();
        assert!(
            state
                .is_confirmed(&mailbox, &BlobDigest::of(b"x"), horizon)
                .unwrap()
        );
        assert!(
            !state
                .is_confirmed(
                    &mailbox,
                    &BlobDigest::of(b"x"),
                    window().horizon_at(NOW + CONFIRM_REPAIR_HORIZON_MS)
                )
                .unwrap()
        );
    }
}
