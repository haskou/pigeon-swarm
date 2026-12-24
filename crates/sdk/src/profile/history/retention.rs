// SPDX-License-Identifier: AGPL-3.0-only
//! The optional retention of the history at the profile: the setting, the run of the prune and
//! its schedule (ADR 0028 section 2.10). The rule is `pigeon_core::history::retention`, the
//! chunk transaction is `pigeon_store::history::prune_chunk_in`; this module joins them.
//!
//! A run walks every stored contact and, for each, one transaction per chunk until a chunk deletes
//! nothing, so the store writer is free between chunks. It runs after the first receive round of
//! an open that hands out nothing, whether the node answered the reads or not, then every
//! [`pigeon_core::history::retention::PRUNE_PERIOD`], and at once when the user turns retention on
//! or lowers the count. It never fails its caller: a store that fails ends the run for that
//! conversation and the next run tries again. A close of the handle ends the run before its next
//! chunk, and the first run of the next open does the rest. Nothing it logs names an account, a row
//! or a text.
//! The match on a chunk's step lists every variant (`wildcard_enum_match_arm` is denied on the
//! function).

use std::sync::{Mutex, PoisonError};

use pigeon_core::{
    history::retention::{PRUNE_PERIOD, RetentionSetting},
    schedule::period_elapsed,
};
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

/// When the prune last ran in this open. In memory, so every open starts again from "no run yet".
#[derive(Default)]
pub(crate) struct RetentionSchedule {
    last: Mutex<Option<u64>>,
}

impl RetentionSchedule {
    fn due(&self, now: u64) -> bool {
        period_elapsed(*self.state(), now, PRUNE_PERIOD)
    }

    fn ran(&self, now: u64) {
        *self.state() = Some(now);
    }

    fn state(&self) -> std::sync::MutexGuard<'_, Option<u64>> {
        // Every write is a whole value, so a poisoned lock holds a whole value.
        self.last.lock().unwrap_or_else(PoisonError::into_inner)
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
        Ok(self.write_history_retention(setting, &Closing::never())?)
    }

    /// [`Profile::history_retention`] with the store error as it is.
    ///
    /// # Errors
    /// [`pigeon_store::error::HistoryError::HistoryMalformed`] for a record the store would not
    /// write; the prune treats it as off.
    pub(crate) fn read_history_retention(&self) -> Result<Option<RetentionSetting>, StoreError> {
        history::retention(&self.database)
    }

    /// [`Profile::set_history_retention`] with the store error as it is, for a handle whose close
    /// `closing` tells: it ends the run, and the setting stays stored.
    ///
    /// # Errors
    /// The store errors of the write of the setting; nothing changes then.
    pub(crate) fn write_history_retention(
        &self,
        setting: Option<RetentionSetting>,
        closing: &Closing,
    ) -> Result<(), StoreError> {
        let old = self.read_history_retention().unwrap_or(None);
        self.transact_with::<_, StoreError>(|transaction| {
            history::set_retention(transaction, setting)
        })?;
        if needs_run_now(old, setting) {
            self.run_history_prune(closing);
        }
        Ok(())
    }

    /// Runs the prune when the schedule of this open says one is due, until it ends or `closing`
    /// is requested. Never fails the caller.
    pub(crate) fn prune_history_until(&self, closing: &Closing) {
        let Ok(now) = unix_seconds(self.wall_clock.as_ref()) else {
            return;
        };
        if self.history_retention_schedule.due(now) {
            self.run_history_prune(closing);
        }
    }

    /// Prunes every stored contact's conversation under the setting, chunk by chunk, and records
    /// the time of the run. With retention off, or its record malformed, nothing is read of the
    /// contacts. A clock that gives no time runs nothing: whether a copy may still be sealed again
    /// cannot be said, and the next run with a time prunes.
    fn run_history_prune(&self, closing: &Closing) {
        let Ok(now) = unix_seconds(self.wall_clock.as_ref()) else {
            return;
        };
        self.history_retention_schedule.ran(now);
        if !matches!(self.read_history_retention(), Ok(Some(_))) {
            return;
        }
        let accounts = match contacts::stored_account_ids(&self.database) {
            Ok(accounts) => accounts,
            Err(error) => {
                tracing::warn!(
                    error = %pigeon_platform::error_chain::chain_text(&error),
                    "the conversations to prune could not be listed"
                );
                return;
            }
        };
        for account in accounts.iter().flatten() {
            self.prune_conversation(account, now, closing);
        }
    }

    /// One transaction per chunk of the conversation with `account`, until a chunk deletes
    /// nothing or the handle closes. `now` is the time of the run in unix seconds. A store that
    /// fails ends the walk of this conversation.
    #[deny(clippy::wildcard_enum_match_arm)] // step enum: list every variant, no `_`
    fn prune_conversation(
        &self,
        account: &pigeon_crypto::account::AccountId,
        now: u64,
        closing: &Closing,
    ) {
        let mut run = PruneRun::new(self.outbox_settings(), now);
        while !closing.is_requested() {
            let step = self.transact_with::<_, StoreError>(|transaction| {
                history::prune_chunk_in(transaction, account, &mut run)
            });
            match step {
                Ok(PruneStep::Pruned { .. }) => {}
                Ok(PruneStep::Off | PruneStep::Skipped(_)) => return,
                Err(error) => {
                    tracing::warn!(
                        error = %pigeon_platform::error_chain::chain_text(&error),
                        "a conversation of the chat history could not be pruned"
                    );
                    return;
                }
            }
        }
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
        *self.history_retention_schedule.state()
    }
}

#[cfg(test)]
mod tests;
