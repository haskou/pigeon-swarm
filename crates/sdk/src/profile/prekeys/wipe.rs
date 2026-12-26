// SPDX-License-Identifier: AGPL-3.0-only
//! The two wipes of the retired prekeys, the static pair with its seen base keys and the one-time
//! keys (ADR 0014 section 2.6.1; row P5 of ADR 0025 Appendix A). Neither asks a node, so neither
//! waits for one, and both are synchronous, so a round that is cut never splits them.
//!
//! - **Read to the end** ([`Profile::wipe_read_to_end`]), at the end of a round that hands out no
//!   message: every key whose 30 days ended at or before the oldest time at which an own network
//!   was read to the end. A first message that waits is opened before its key goes.
//! - **The late rule** ([`Profile::check_late_wipe`]), at the start of every attempt to read: the
//!   keys that are 60 days old after a day of tries, whatever was read
//!   (`pigeon_core::registration::late_wipe`).
//!
//! A stamp that is later than the clock would hold its key for as long as the clock was ahead, so
//! the look for late keys first settles such times (`rotation::clock_ahead`).
//!
//! A clock that gives no time wipes nothing. An error is logged without a key and fails no caller;
//! the error of one kind of key does not stop the wipe of the other.

use std::time::{Duration, SystemTime, UNIX_EPOCH};

use pigeon_core::{
    registration::{
        late_wipe::{LateKeys, LateStep, due_time_of, judged_at, late_step},
        noted_time::NotedTime,
    },
    time::seconds_of,
};
use pigeon_crypto::clock::Clock;
use pigeon_platform::error_chain::chain_text;

use crate::profile::{
    Profile, ProfileError,
    pending_publication::retired::{StoredRetired, WipedDevice, stamp_unpublished, wipe_due},
    wall_clock::unix_millis,
};

/// The name of the note of the late rule in the database.
const LATE_NOTE_RECORD_NAME: &str = "prekeys.late-wipe.v1";

/// A clock that shows one time, in Unix milliseconds: the time up to which a wipe counts, which is
/// never later than the wall clock of the profile.
pub(super) struct UpTo(pub(super) u64);

impl Clock for UpTo {
    fn now(&self) -> SystemTime {
        UNIX_EPOCH + Duration::from_millis(self.0)
    }
}

impl Profile {
    /// Wipes the retired keys that were due when every own network was read to the end, once at
    /// the first proof of an open and then once a day. No network without a proof, and no proof
    /// from later than now.
    pub(crate) fn wipe_read_to_end(&self) {
        let Ok(now) = unix_millis(&*self.wall_clock) else {
            return;
        };
        match self.oldest_read_to_end(now) {
            Ok(Some(read)) => self.wipe_due_at(read),
            Ok(None) => {}
            Err(error) => {
                tracing::warn!(error = %chain_text(&error), "the retired prekeys were not checked");
            }
        }
    }

    /// Wipes every retired key that was due at `read` (Unix milliseconds). The note of the late
    /// rule goes first when something is due, so it never counts for a later key.
    pub(in crate::profile) fn wipe_due_at(&self, read: u64) {
        if let Err(error) = self.forget_note_before_wipe(read) {
            tracing::warn!(error = %chain_text(&error), "the note of the late prekeys was not deleted, so none is wiped");
            return;
        }
        self.wipe_both_kinds(read);
    }

    fn forget_note_before_wipe(&self, read: u64) -> Result<(), ProfileError> {
        let noted = self.database.get(LATE_NOTE_RECORD_NAME)?.is_some();
        if noted && self.count_due([read, read])[0] > 0 {
            self.database.delete(LATE_NOTE_RECORD_NAME)?;
        }
        Ok(())
    }

    /// Looks for late keys, once in an open and then once a day: notes the first ones, and wipes
    /// the ones that were late at a note of a day ago or more. Before that it settles the times
    /// later than the clock and, on a removed device, stamps the keys that have no stamp.
    pub(crate) fn check_late_wipe(&self) {
        let Ok(now) = unix_millis(&*self.wall_clock) else {
            return;
        };
        if !self.late_look_starts(seconds_of(now)) {
            return;
        }
        if let Err(error) = self.settle_times_ahead(now) {
            tracing::warn!(error = %chain_text(&error), "the prekey times later than the clock were not settled");
        }
        self.stamp_keys_when_removed(now);
        if let Err(error) = self.settle_late_keys(now) {
            tracing::warn!(error = %chain_text(&error), "the late prekeys were not settled");
        }
    }

    /// A removed device sends nothing, so no answer can stamp its keys: the pair with no stamp and
    /// the one-time keys that wait for a publication get the time of this look. The two are two
    /// records, and one that fails does not stop the other. A set that cannot be read is no
    /// removal.
    fn stamp_keys_when_removed(&self, now: u64) {
        match self.own_device_is_removed() {
            Ok(true) => {}
            Ok(false) => return,
            Err(error) => {
                tracing::warn!(error = %chain_text(&error), "whether this device was removed was not read, so its prekeys get no stamp");
                return;
            }
        }
        if let Err(error) = self.stamp_retired_pair() {
            tracing::warn!(error = %chain_text(&error), "the retired static prekeys of a removed device were not stamped");
        }
        if let Err(error) = stamp_unpublished(&self.database, &self.wiped_device(), seconds_of(now))
        {
            tracing::warn!(error = %chain_text(&error), "the retired one-time prekeys of a removed device were not stamped");
        }
    }

    fn wiped_device(&self) -> WipedDevice<'_> {
        WipedDevice {
            vault: &self.vault,
            registration_id: self.signer().registration_id(),
            device_id: self.crypto_device_id(),
        }
    }

    fn settle_late_keys(&self, now: u64) -> Result<(), ProfileError> {
        let stored = self.database.get(LATE_NOTE_RECORD_NAME)?;
        let note = NotedTime::read(stored.as_deref().map(Vec::as_slice));
        let late = self.count_late(judged_at(note, now), now);
        match late_step(late, note, now) {
            LateStep::Leave => {}
            LateStep::Forget => self.database.delete(LATE_NOTE_RECORD_NAME)?,
            LateStep::Note => self.note_late_keys(now)?,
            LateStep::Wipe {
                late_at,
                note_again,
            } => {
                if note_again {
                    self.note_late_keys(now)?;
                } else {
                    self.database.delete(LATE_NOTE_RECORD_NAME)?;
                }
                if let Some(due_at) = due_time_of(late_at) {
                    self.wipe_both_kinds(due_at);
                }
            }
        }
        Ok(())
    }

    fn note_late_keys(&self, now: u64) -> Result<(), ProfileError> {
        Ok(self
            .database
            .put(LATE_NOTE_RECORD_NAME, &NotedTime::record_at(now))?)
    }

    /// The keys that are late now, and those that were at the time of the note.
    fn count_late(&self, noted: Option<u64>, now: u64) -> LateKeys {
        let Some(due_now) = due_time_of(now) else {
            return LateKeys::default();
        };
        // No key is due at 0: every stamp is later.
        let due_then = noted.and_then(due_time_of).unwrap_or(0);
        let [at_note, now] = self.count_due([due_then, due_now]);
        LateKeys { now, at_note }
    }

    /// How many retired keys were due at each of two times (Unix milliseconds), the earlier one
    /// first; the pair counts as one key. A kind that cannot be read counts as none.
    fn count_due(&self, times: [u64; 2]) -> [usize; 2] {
        let mut due = [0, 0];
        match self.held_pair_due(times) {
            Ok(pair) => add(&mut due, pair.map(usize::from)),
            Err(error) => {
                tracing::warn!(error = %chain_text(&error), "the retired static prekeys were not read");
            }
        }
        match StoredRetired::read(&self.database) {
            Ok(stored) => add(
                &mut due,
                times.map(|at| stored.list.due_at(seconds_of(at)).len()),
            ),
            Err(error) => {
                tracing::warn!(error = %chain_text(&error), "the retired one-time prekeys were not read");
            }
        }
        due
    }

    /// Whether the retired pair was due at each of two times, the earlier one first: the wipe of
    /// the sealed set on an opened copy, which is dropped.
    fn held_pair_due(&self, times: [u64; 2]) -> Result<[bool; 2], ProfileError> {
        let held = self.vault.sealed_prekeys(
            &self.database,
            self.signer().registration_id(),
            self.crypto_device_id(),
        )?;
        let Some(mut held) = held else {
            return Ok([false; 2]);
        };
        let [first, second] = times.map(|at| held.prekeys.drop_retired(&UpTo(at)).is_some());
        Ok([first, first || second])
    }

    /// Wipes the pair with its seen base keys and the one-time keys that were due at `at` (Unix
    /// milliseconds), each kind in its own transaction.
    fn wipe_both_kinds(&self, at: u64) {
        let (device, clock) = (self.wiped_device(), UpTo(at));
        if let Err(error) = device.vault.drop_retired_prekeys(
            &self.database,
            device.registration_id,
            device.device_id,
            &clock,
        ) {
            tracing::warn!(error = %chain_text(&error), "the retired static prekeys were not wiped");
        }
        if let Err(error) = wipe_due(&self.database, &device, &clock) {
            tracing::warn!(error = %chain_text(&error), "the retired one-time prekeys were not wiped");
        }
    }
}

fn add(sum: &mut [usize; 2], more: [usize; 2]) {
    for (sum, more) in sum.iter_mut().zip(more) {
        *sum += more;
    }
}
