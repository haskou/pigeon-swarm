// SPDX-License-Identifier: AGPL-3.0-only
//! The clean-up of the T1 attempt list of a profile path (ADR 0008 section
//! 2.10 [PS-967]; holder SL-HOLD-PS959-r3 3/8 P0 to P4, SL-HOLD-PS967 8/6).
//!
//! The one SDK call of `KeyFiles::clean_up_attempts`, always with the T1 store
//! of the [`Environment`] (whatever the kind of the key file: a list inherited
//! from an earlier attempt can sit beside a later T0 or T2 profile), never asked
//! whether the store is there and never gated on a selection. Where it runs:
//!
//! - P1, an open: after a successful unlock and the removal of the stray
//!   locators, as the last step before the profile is handed out; never after a
//!   creation, in a confirmation by password or on an open that was refused;
//! - P2, a creation: before each T1 record, after the selection said T1 (there
//!   is no key file on that branch);
//! - P3, an activation: after each clearing of an incomplete creation, also one
//!   that failed, never before one (finding F6: a run before the clearing drops
//!   a live entry, and the clearing then removes the locator that named it);
//! - P4: never while a recorded attempt lives (the attempt holds the only
//!   borrow of the lock).
//!
//! It never fails what it runs in: the result of the open or the set-up is fixed
//! before it runs, and only the class of a failure and the counts of the report
//! are logged, never a name, a path or a byte of the store.

use pigeon_platform::profile_lock::ProfileLock;
use pigeon_store::key_files::{CleanUpReport, KeyFiles};

use super::super::{Environment, held_lock::HeldLock};

/// The clean-up of an open (P1) for the lock the handle holds. A handle without
/// the lock (only the play of a second process in a unit test) cleans nothing.
pub(in crate::profile) fn clean_up_key_store(
    files: &KeyFiles<'_>,
    lock: &mut HeldLock,
    environment: &Environment,
) {
    match lock {
        HeldLock::Held(held) => clean_up_under_lock(files, held, environment),
        #[cfg(test)]
        HeldLock::Shared {} => {}
    }
}

/// The clean-up under `lock`, the profile lock of the database `files` names:
/// the creation (P2) and the activation (P3) run it directly, the open through
/// [`clean_up_key_store`].
pub(crate) fn clean_up_under_lock(
    files: &KeyFiles<'_>,
    lock: &mut ProfileLock,
    environment: &Environment,
) {
    #[expect(
        clippy::disallowed_methods,
        reason = "the one SDK clean-up of the T1 attempt list, with the T1 store of the environment (card PS-959, holder SL-HOLD-PS959-r3 P0)"
    )]
    let outcome = files.clean_up_attempts(lock, environment.os_keychain());
    match outcome {
        Ok(report) => report_kept_entries(report),
        Err(error) => tracing::warn!(
            %error,
            "the key store clean-up of this profile did not run; the next unlock tries again"
        ),
    }
}

/// Warns when a run kept an entry: its item may still be in the store, and the
/// next clean-up at this path tries it again. Counts only.
fn report_kept_entries(report: CleanUpReport) {
    if report.kept > 0 {
        tracing::warn!(
            retired = report.retired,
            dropped_live = report.dropped_live,
            kept = report.kept,
            stopped = report.stopped,
            "the key store clean-up kept entries of earlier set-ups; the next unlock tries again"
        );
    }
}
