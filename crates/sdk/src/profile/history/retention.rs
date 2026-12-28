// SPDX-License-Identifier: AGPL-3.0-only
//! The optional retention of the history at the profile: the setting, the run of the prune and
//! its schedule (ADR 0028 section 2.10). The rule is `pigeon_core::history::retention`, the
//! chunk transaction is `pigeon_store::history::prune_chunk_in`; this module joins them.
//!
//! A run ([`HistoryPrune`]) walks every stored contact part by part: a part is one chunk that
//! deletes, one transaction, after the conversations before it that have nothing to delete, each
//! in a transaction of its own. The owner thread of a handle does one part between two commands; a
//! profile with no handle does them in a loop. A run is due after the first receive round of an
//! open that hands out nothing, whether the node answered the reads or not, then every
//! [`pigeon_core::history::retention::PRUNE_PERIOD`], and starts at once when the user turns
//! retention on or lowers the count. It never fails its caller: a store that fails ends the run for
//! that conversation. A run that a close cut is finished by the first run of the next open. Nothing
//! it logs names an account, a row or a text. The match on the step of a chunk lists every variant
//! (`wildcard_enum_match_arm` is denied on the function).

use std::{
    collections::VecDeque,
    mem,
    sync::{Mutex, MutexGuard, PoisonError},
};

use pigeon_core::{
    history::retention::{PRUNE_PERIOD, RetentionSetting},
    schedule::period_elapsed,
};
use pigeon_crypto::account::AccountId;
use pigeon_store::{
    contacts,
    error::StoreError,
    history::{self, PruneStep},
    outbox::PruneRun,
};

use crate::{
    closing::Closing,
    error::SdkError,
    profile::{Profile, wall_clock::unix_seconds},
};

/// The most conversations with nothing to delete that one part passes. A run begins with the first
/// contact at each open, so a part for each such conversation could keep a program that is open for
/// a short time from ever reaching the last ones; the bound keeps a part short.
const MOST_QUIET_CONVERSATIONS: usize = 64;

/// When the prune last ran in this open, and who makes a run that is due. In memory, so every open
/// starts again from "no run yet".
#[derive(Default)]
pub(crate) struct RetentionSchedule {
    state: Mutex<ScheduleState>,
}

#[derive(Default)]
struct ScheduleState {
    last: Option<u64>,
    due_runs: DueRuns,
}

/// Who makes the run that a receive round finds due.
#[derive(Clone, Copy, Default, PartialEq, Eq)]
enum DueRuns {
    /// The round itself, to its end: no handle serves the profile.
    #[default]
    InTheRound,
    /// The owner thread of a handle, which has no note of one yet.
    NoneNoted,
    /// The owner thread of a handle, after the command of the round.
    Noted,
}

impl RetentionSchedule {
    fn due(&self, now: u64) -> bool {
        period_elapsed(self.state().last, now, PRUNE_PERIOD)
    }

    fn ran(&self, now: u64) {
        self.state().last = Some(now);
    }

    fn state(&self) -> MutexGuard<'_, ScheduleState> {
        // Every write is a whole value, so a poisoned lock holds a whole value.
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

/// Whether setting `new` after `old` calls for a run now: retention was turned on, or the count
/// was lowered. A higher count, the same count and off call for none.
fn needs_run_now(old: Option<RetentionSetting>, new: Option<RetentionSetting>) -> bool {
    match (old, new) {
        (_, None) => false,
        (None, Some(_)) => true,
        (Some(old), Some(new)) => new.rows() < old.rows(),
    }
}

/// The run of the prune that is open, if any, and the callers that wait for its end. `W` is what
/// answers such a caller.
pub(crate) struct HistoryPrune<W> {
    open: Option<OpenPrune>,
    waiting: Vec<W>,
}

/// A run over the stored contacts, between two of its parts.
struct OpenPrune {
    /// The time of the run in unix seconds, one for all its parts: a copy that could be sealed again
    /// when the run began keeps its text to the end of the run.
    now: u64,
    /// The conversations still to do, the one in work first.
    accounts: VecDeque<AccountId>,
    /// What the chunks of the conversation in work share.
    chunks: PruneRun,
}

impl<W> HistoryPrune<W> {
    /// No run is open.
    pub(crate) const fn none() -> Self {
        Self {
            open: None,
            waiting: Vec::new(),
        }
    }

    pub(crate) const fn is_open(&self) -> bool {
        self.open.is_some()
    }

    /// Opens a run over every stored contact of `profile`. A run that is open starts again with the
    /// first contact, for a lower count reaches the ones it left behind; its callers wait for the new
    /// end. It goes on as it was when no run can begin.
    pub(crate) fn begin(&mut self, profile: &Profile) {
        if let Some(run) = OpenPrune::begin(profile) {
            self.open = Some(run);
        }
    }

    /// Opens the run that a receive round noted, if there is one. A run that is open is not started
    /// again.
    pub(crate) fn begin_noted(&mut self, profile: &Profile) {
        if profile.takes_noted_prune() && !self.is_open() {
            self.begin(profile);
        }
    }

    /// Has `caller` wait for the end of the open run, or gives it back when none is open.
    pub(crate) fn wait(&mut self, caller: W) -> Option<W> {
        if !self.is_open() {
            return Some(caller);
        }
        self.waiting.push(caller);
        None
    }

    /// Does the next part of the open run. Gives the callers that waited when it was the last one.
    pub(crate) fn next_part(&mut self, profile: &Profile) -> Vec<W> {
        if self.open.as_mut().is_some_and(|run| run.part(profile)) {
            return Vec::new();
        }
        self.end()
    }

    /// Ends the open run where it stands, and gives the callers that waited.
    pub(crate) fn end(&mut self) -> Vec<W> {
        self.open = None;
        mem::take(&mut self.waiting)
    }
}

impl OpenPrune {
    /// A run over every stored contact of `profile`, whose time it records. `None` with retention
    /// off, or its record malformed: no contact is read. `None` too when the contacts cannot be
    /// listed, and for a clock that gives no time: whether a copy may still be sealed again cannot
    /// be said, and the next run with a time prunes.
    fn begin(profile: &Profile) -> Option<Self> {
        let now = unix_seconds(profile.wall_clock.as_ref()).ok()?;
        profile.history_retention_schedule.ran(now);
        if !matches!(profile.read_history_retention(), Ok(Some(_))) {
            return None;
        }
        match contacts::stored_account_ids(&profile.database) {
            Ok(accounts) => Some(Self {
                now,
                accounts: accounts.into_iter().flatten().collect(),
                chunks: PruneRun::new(profile.outbox_settings(), now),
            }),
            Err(error) => {
                tracing::warn!(
                    error = %pigeon_platform::error_chain::chain_text(&error),
                    "the conversations to prune could not be listed"
                );
                None
            }
        }
    }

    /// One chunk that deletes, in a transaction of its own, or [`MOST_QUIET_CONVERSATIONS`] that
    /// delete nothing, each in one of its own: such a chunk ends its conversation, and the part goes
    /// on with the next. So each part deletes rows, and what is deleted stays so at the next open, or
    /// passes that many conversations. Whether a part is left. A store that fails ends the walk of
    /// the conversation.
    #[deny(clippy::wildcard_enum_match_arm)] // step enum: list every variant, no `_`
    fn part(&mut self, profile: &Profile) -> bool {
        for _ in 0..MOST_QUIET_CONVERSATIONS {
            let Some(account) = self.accounts.front() else {
                return false;
            };
            let step = profile.transact_with::<_, StoreError>(|transaction| {
                history::prune_chunk_in(transaction, account, &mut self.chunks)
            });
            match step {
                Ok(PruneStep::Pruned { .. }) => return true,
                Ok(PruneStep::Skipped(_)) => {}
                Ok(PruneStep::Off) => return false,
                Err(error) => tracing::warn!(
                    error = %pigeon_platform::error_chain::chain_text(&error),
                    "a conversation of the chat history could not be pruned"
                ),
            }
            self.accounts.pop_front();
            self.chunks = PruneRun::new(profile.outbox_settings(), self.now);
        }
        !self.accounts.is_empty()
    }
}

impl Profile {
    /// The retention setting: `None` when retention is off (the default). A conversation keeps
    /// its newest rows up to the count; the prune deletes the older ones (ADR 0028 section 2.10).
    ///
    /// # Errors
    /// [`SdkError::Store`] for a record the store would not write (the prune treats it as off)
    /// and for a store that cannot be read.
    pub fn history_retention(&self) -> Result<Option<RetentionSetting>, SdkError> {
        Ok(self.read_history_retention()?)
    }

    /// Stores `setting` (`None`: off) and, when it turns retention on or lowers the count, runs
    /// the prune at once over every stored contact. A malformed record counts as off, so the
    /// setting that replaces it runs. The run never fails the call: the setting is stored before
    /// it starts.
    ///
    /// # Errors
    /// [`SdkError::Store`] for the store errors of the write of the setting; nothing changes
    /// then.
    pub fn set_history_retention(&self, setting: Option<RetentionSetting>) -> Result<(), SdkError> {
        if self.write_history_retention(setting)? {
            self.run_history_prune(&Closing::never());
        }
        Ok(())
    }

    /// [`Profile::history_retention`] with the store error as it is.
    ///
    /// # Errors
    /// [`pigeon_store::error::HistoryError::HistoryMalformed`] for a record the store would not
    /// write; the prune treats it as off.
    pub(crate) fn read_history_retention(&self) -> Result<Option<RetentionSetting>, StoreError> {
        history::retention(&self.database)
    }

    /// Stores `setting` and says whether it calls for a run now.
    ///
    /// # Errors
    /// The store errors of the write of the setting; nothing changes then.
    pub(crate) fn write_history_retention(
        &self,
        setting: Option<RetentionSetting>,
    ) -> Result<bool, StoreError> {
        let old = self.read_history_retention().unwrap_or(None);
        self.transact_with::<_, StoreError>(|transaction| {
            history::set_retention(transaction, setting)
        })?;
        Ok(needs_run_now(old, setting))
    }

    /// From now on a run that is due is noted for the owner thread of a handle, which does it part
    /// by part ([`HistoryPrune::begin_noted`]).
    pub(crate) fn notes_due_prunes(&self) {
        self.history_retention_schedule.state().due_runs = DueRuns::NoneNoted;
    }

    /// When the schedule of this open says a run is due: notes it for the owner thread of the
    /// handle, or with no handle does it, until it ends or `closing` is requested. Never fails the
    /// caller.
    pub(crate) fn prune_history_until(&self, closing: &Closing) {
        let Ok(now) = unix_seconds(self.wall_clock.as_ref()) else {
            return;
        };
        if !self.history_retention_schedule.due(now) {
            return;
        }
        let due_runs = self.history_retention_schedule.state().due_runs;
        match due_runs {
            DueRuns::InTheRound => self.run_history_prune(closing),
            DueRuns::NoneNoted | DueRuns::Noted => {
                self.history_retention_schedule.state().due_runs = DueRuns::Noted;
            }
        }
    }

    /// Whether a run was noted since the last time this was asked.
    fn takes_noted_prune(&self) -> bool {
        let mut state = self.history_retention_schedule.state();
        let noted = state.due_runs == DueRuns::Noted;
        if noted {
            state.due_runs = DueRuns::NoneNoted;
        }
        noted
    }

    /// A whole run with nothing between its parts, until it ends or `closing` is requested.
    fn run_history_prune(&self, closing: &Closing) {
        let Some(mut run) = OpenPrune::begin(self) else {
            return;
        };
        while !closing.is_requested() && run.part(self) {}
    }
}

#[cfg(test)]
impl Profile {
    /// The prune of a profile that no handle closes, when one is due.
    pub(crate) fn prune_history_when_due(&self) {
        self.prune_history_until(&Closing::never());
    }

    /// When the prune last ran in this open (unix seconds), with retention on or off.
    pub(crate) fn history_prune_time_for_a_test(&self) -> Option<u64> {
        self.history_retention_schedule.state().last
    }
}

#[cfg(test)]
mod tests;
