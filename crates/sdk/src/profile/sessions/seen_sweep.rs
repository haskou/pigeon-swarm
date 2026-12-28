// SPDX-License-Identifier: AGPL-3.0-only
//! The expiry sweep of the seen message ids of an open profile (ADR 0021 section 2.6.2, "Seen
//! message ids (receiver)"): when it is due, and the call that runs it.
//!
//! The sweep runs from a receiver once every receiver of this open has read its mailbox and its
//! intro queue with nothing new left, then once per [`SWEEP_PERIOD`]: [`SeenSweep`] is the state
//! of the profile and a [`SweepSeat`] is one receiver's place in it. The state is in memory, so
//! every open starts again from "no sweep yet". The records and the deletion are
//! `pigeon_store::seen_messages::sweep_while`.

use std::sync::{Mutex, MutexGuard, PoisonError};

use pigeon_core::{schedule::period_elapsed, seen_messages::SWEEP_PERIOD, time::seconds_of};
use pigeon_store::seen_messages::sweep_while;

use crate::{
    closing::Closing,
    profile::{Profile, wall_clock::unix_millis},
};

/// The sweep state of one open profile: how many receivers run, how many of them have caught up,
/// and when the last sweep ran. In memory, so every open starts again from "no sweep yet".
#[derive(Default)]
pub(crate) struct SeenSweep {
    state: Mutex<SweepState>,
}

#[derive(Default)]
struct SweepState {
    running: usize,
    caught_up: usize,
    last: Option<u64>,
}

impl SeenSweep {
    /// The place of a receiver that starts running; it leaves the state when dropped.
    pub(crate) fn seat(&self) -> SweepSeat<'_> {
        self.state().running += 1;
        SweepSeat {
            sweep: self,
            caught_up: false,
        }
    }

    /// Whether a sweep is due at `now` (unix seconds): every running receiver has caught up and
    /// no sweep ran in the last [`SWEEP_PERIOD`]; a clock set back counts as due.
    fn due(&self, now: u64) -> bool {
        let state = self.state();
        state.running == state.caught_up && period_elapsed(state.last, now, SWEEP_PERIOD)
    }

    /// A sweep ran at `now`.
    fn swept(&self, now: u64) {
        self.state().last = Some(now);
    }

    fn state(&self) -> MutexGuard<'_, SweepState> {
        // Every write is a whole value, so a poisoned lock holds a whole value.
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

/// One receiver's place in the [`SeenSweep`] of its profile.
pub(crate) struct SweepSeat<'profile> {
    sweep: &'profile SeenSweep,
    caught_up: bool,
}

impl SweepSeat<'_> {
    /// The receiver has read its mailbox and its intro queue once with nothing new left.
    pub(crate) fn caught_up(&mut self) {
        if !self.caught_up {
            self.caught_up = true;
            self.sweep.state().caught_up += 1;
        }
    }
}

impl Drop for SweepSeat<'_> {
    fn drop(&mut self) {
        let mut state = self.sweep.state();
        state.running = state.running.saturating_sub(1);
        if self.caught_up {
            state.caught_up = state.caught_up.saturating_sub(1);
        }
    }
}

impl Profile {
    /// The sweep state of this open.
    pub(crate) const fn seen_sweep(&self) -> &SeenSweep {
        &self.seen_sweep
    }

    /// Sweeps the expired seen ids when the state of this open says one is due. Never fails the
    /// caller: a store that fails leaves the sweep due, and so does a close of the handle, at which
    /// the sweep ends before its next chunk.
    pub(crate) fn sweep_seen_ids_until(&self, closing: &Closing) {
        let Ok(now_ms) = unix_millis(self.wall_clock.as_ref()) else {
            return;
        };
        let now = seconds_of(now_ms);
        if !self.seen_sweep.due(now) {
            return;
        }
        match sweep_while(&self.database, now_ms, || !closing.is_requested()) {
            Ok(report) if report.stopped => {
                tracing::debug!(
                    chunks = report.chunks,
                    "a close ended the sweep of the seen ids"
                );
            }
            Ok(report) => {
                self.seen_sweep.swept(now);
                tracing::debug!(
                    deleted = report.deleted,
                    marks_deleted = report.marks_deleted,
                    chunks = report.chunks,
                    "the expired seen message ids were swept"
                );
            }
            Err(error) => tracing::warn!(
                error = %pigeon_platform::error_chain::chain_text(&error),
                "the expired seen message ids could not be swept"
            ),
        }
    }
}

#[cfg(test)]
impl Profile {
    /// The sweep of a profile that no handle closes.
    pub(crate) fn sweep_seen_ids(&self) {
        self.sweep_seen_ids_until(&Closing::never());
    }
}

#[cfg(test)]
mod tests;
