// SPDX-License-Identifier: AGPL-3.0-only
//! The times of the own prekeys that are later than the clock (ADR 0014 section 2.6.1): the stamp
//! of the retired pair, the stamps of the retired one-time keys, the creation time of the current
//! pair, and the rotation time of a pair that has no stamp. The device acts on them only after a
//! look noted one and 30 days passed (`pigeon_core::registration::clock_ahead`).
//!
//! The look ([`Profile::settle_times_ahead`]) is the first part of the look for late keys and
//! writes the stamps. The two other times are acted on by the static step, through
//! [`Profile::ahead_has_lasted`]: row P1 takes such a creation time as due, row P4 such a rotation
//! time as past the silent bound. A kind that cannot be read is logged without a key and counts as
//! not ahead, so it can only make the device wait longer.

use pigeon_core::{
    registration::{
        clock_ahead::{AheadStep, ahead_step},
        noted_time::NotedTime,
        resign::FIRST_SIGNED,
    },
    time::seconds_of,
};
use pigeon_platform::error_chain::chain_text;

use super::RotationError;
use crate::profile::{
    Profile, ProfileError,
    pending_publication::{
        retired::{StoredRetired, bring_back_stamps},
        signed_floor::StoredFloor,
    },
    prekeys::wipe::UpTo,
    wall_clock::unix_millis,
};

/// The name of the mark in the database.
const MARK_RECORD_NAME: &str = "prekeys.clock-ahead.v1";

impl Profile {
    /// One look at `now` (Unix milliseconds): the rows A1 to A4 of `ahead_step`.
    pub(in crate::profile::prekeys) fn settle_times_ahead(
        &self,
        now: u64,
    ) -> Result<(), ProfileError> {
        match ahead_step(self.a_time_is_ahead(now), self.ahead_mark()?, Some(now)) {
            AheadStep::Leave => {}
            AheadStep::Forget => self.forget_ahead_mark()?,
            AheadStep::Mark => self
                .database
                .put(MARK_RECORD_NAME, &NotedTime::record_at(now))?,
            AheadStep::Act => self.bring_back_both_stamps(now),
        }
        Ok(())
    }

    /// Whether a time that is later than the clock may be acted on now: a look noted one 30 days
    /// ago or more.
    pub(super) fn ahead_has_lasted(&self) -> Result<bool, ProfileError> {
        let now = unix_millis(&*self.wall_clock).ok();
        Ok(ahead_step(true, self.ahead_mark()?, now) == AheadStep::Act)
    }

    /// Deletes the mark, so the next time that is later than the clock has its own 30 days.
    pub(super) fn forget_ahead_mark(&self) -> Result<(), ProfileError> {
        Ok(self.database.delete(MARK_RECORD_NAME)?)
    }

    fn ahead_mark(&self) -> Result<NotedTime, ProfileError> {
        let stored = self.database.get(MARK_RECORD_NAME)?;
        Ok(NotedTime::read(stored.as_deref().map(Vec::as_slice)))
    }

    fn a_time_is_ahead(&self, now: u64) -> bool {
        let pairs = self.a_pair_is_ahead(now).unwrap_or_else(|error| {
            tracing::warn!(error = %chain_text(&error), "the times of the static prekeys were not read");
            false
        });
        let seconds = seconds_of(now);
        pairs
            || StoredRetired::read(&self.database).map_or_else(
                |error| {
                    tracing::warn!(error = %chain_text(&error), "the stamps of the one-time prekeys were not read");
                    false
                },
                |stored| stored.list.with_no_stamp_after(seconds) != stored.list,
            )
    }

    /// The creation time of the current pair, the stamp of the retired one or, while it has none,
    /// the time of its rotation. The stamps are tried on an opened copy, which is dropped.
    fn a_pair_is_ahead(&self, now: u64) -> Result<bool, RotationError> {
        let Some(held) = self.held_static_pair()? else {
            return Ok(false);
        };
        let (mut prekeys, clock) = (held.prekeys, &UpTo(now));
        if prekeys.current_pair_is_later_than(clock)
            || prekeys
                .bring_back_retired_stamp(clock)
                .map_err(ProfileError::from)?
        {
            return Ok(true);
        }
        let had_no_stamp = prekeys.stamp_retired(clock).map_err(ProfileError::from)?;
        if !had_no_stamp {
            return Ok(false);
        }
        let floor = StoredFloor::read(self, FIRST_SIGNED)?;
        let record = self.kept_record(&prekeys, &floor)?;
        Ok(record.rotated_at() > seconds_of(now))
    }

    /// Sets every stamp that is later than `now` to `now`. The two are two records, and one that
    /// fails does not stop the other: the next look tries again.
    fn bring_back_both_stamps(&self, now: u64) {
        if let Err(error) =
            self.change_stamp(|prekeys| prekeys.bring_back_retired_stamp(&UpTo(now)))
        {
            tracing::warn!(error = %chain_text(&error), "the stamp of the retired static prekeys was not brought back");
        }
        if let Err(error) = bring_back_stamps(&self.database, seconds_of(now)) {
            tracing::warn!(error = %chain_text(&error), "the stamps of the one-time prekeys were not brought back");
        }
    }
}
