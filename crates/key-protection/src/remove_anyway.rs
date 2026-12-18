// SPDX-License-Identifier: AGPL-3.0-only
//! The confirmed remove-anyway of the T1 attempt list, as one entry (spec
//! section 3.15.7, "Remove anyway"; ADR 0008 section 2.10).
//!
//! An entry stays on the attempt list until its key store proves its item gone,
//! so a key store that is gone for good leaves pending entries.
//! [`forget_key_store_attempts`] lets the unanswered ones go after the user
//! confirmed. It is the only product caller of `KeyFiles::remove_anyway`,
//! `KeyFiles::remove_anyway_preview` and the confirmation constructor; the bans
//! of the dependent and of the members above it hold their sites out; the other
//! members that can name them carry none yet. Order: count under the lock,
//! release it; a count of 0 ends the call; `confirm` runs with no lock held, so a question
//! that waits for a person blocks no process; only `Ok(true)` takes the lock
//! again, makes the value and lets `KeyFiles::remove_anyway` judge the list
//! again. The caller makes the one promise this module cannot check: that
//! `Ok(true)` is a person's answer.

use std::path::Path;

use pigeon_platform::{keystore::FactorSource, profile_lock::ProfileLock};
use pigeon_store::{
    error::StoreError,
    key_files::{
        FileSystem, KeyFiles, PlatformFiles, RemoveAnywayConfirmation, RemoveAnywayReport,
    },
};

use crate::{error::KeyProtectionError, held_lock::take_profile_lock, t1_store::T1Store};
use pigeon_key_protection_charter::KeyProtectionCharter;

/// What a confirmed call did with each entry of the attempt list. Counts only:
/// no name and no path. Every entry is counted once.
#[must_use]
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct ForgetReport {
    /// Entries the key store confirmed gone (`Deleted` or `AbsentFinal`): the
    /// only count whose item is known to be gone.
    pub retired: usize,
    /// Entries forgotten because no key store is there (no session bus, or no
    /// Secret Service) or their key store answered that it lacks the item: an
    /// attempt of an earlier start of the computer, whose item, if any, is in a
    /// key store this device cannot reach. An interrupted key store keeps them.
    pub dropped: usize,
    /// Entries kept because a key store that is there did not let them go
    /// (locked, busy, refused or too slow to answer).
    pub kept_answering: usize,
    /// Entries kept because the key store adapter failed on them.
    pub kept_adapter_fault: usize,
    /// Entries kept because they were made since this computer last started: an
    /// item of theirs may still be stored.
    pub kept_this_boot: usize,
    /// Entries kept because the start of the computer that made them cannot be
    /// told: they are kept as if made since it last started.
    pub kept_unknown_boot: usize,
    /// Entries kept because they name an older key of a profile at this path.
    pub kept_superseded: usize,
    /// Entries kept because the locator of the profile at this path names them:
    /// the name of its own key.
    pub kept_named_by_the_locator: usize,
}

impl ForgetReport {
    /// How many entries the call kept, whatever the reason: the six `kept_`
    /// counts.
    #[must_use]
    pub const fn kept(&self) -> usize {
        self.kept_answering
            + self.kept_adapter_fault
            + self.kept_this_boot
            + self.kept_unknown_boot
            + self.kept_superseded
            + self.kept_named_by_the_locator
    }
}

impl ForgetReport {
    /// The report of a forget that the lower crate counted.
    fn of_report(report: RemoveAnywayReport) -> Self {
        Self {
            retired: report.retired,
            dropped: report.dropped,
            kept_answering: report.kept_answering,
            kept_adapter_fault: report.kept_adapter_fault,
            kept_this_boot: report.kept_this_boot,
            kept_unknown_boot: report.kept_unknown_boot,
            kept_superseded: report.kept_superseded,
            kept_named_by_the_locator: report.kept_named_by_the_locator,
        }
    }
}

/// How a call of [`forget_key_store_attempts`] ended without an error. The three
/// ends are the whole of the order of the module documentation.
#[must_use]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[expect(
    clippy::exhaustive_enums,
    reason = "the command forgets nothing, is declined or forgets: its three answers, which a caller must each handle"
)]
pub enum ForgetOutcome {
    /// No entry could be forgotten now: nobody was asked and nothing changed.
    NothingToForget,
    /// The answer was not a confirmation: nothing was asked of the key store and
    /// nothing changed.
    Declined,
    /// The call ran after the confirmation; the counts are those of the call
    /// under the lock.
    Forgot(ForgetReport),
}

/// Why [`forget_key_store_attempts`] ended with an error. Nothing was forgotten
/// in any of these cases. No variant carries a name or a path. The three places a
/// call can fail are the whole of the order of the module documentation: the
/// lock, the list and its writes, and the answer; the payloads that can grow are
/// [`KeyProtectionError`] and the error of `confirm`.
#[derive(Debug, thiserror::Error)]
#[expect(
    clippy::exhaustive_enums,
    reason = "the three stages of the forget command (lock, attempts, confirm), each with its own payload type, which a caller must each map"
)]
pub enum ForgetFailure<E: std::error::Error + 'static> {
    /// The profile lock could not be taken: another handle or process holds it
    /// ([`KeyProtectionError::AlreadyOpen`]), the target is refused, or the lock
    /// file cannot be made.
    #[error(transparent)]
    Lock(KeyProtectionError),
    /// The attempt list or the locator of the profile could not be read, or a
    /// write of the call failed (always a [`KeyProtectionError::Store`]). A failed
    /// write leaves every entry of the call in the list.
    #[error(transparent)]
    Attempts(KeyProtectionError),
    /// `confirm` failed: the answer could not be read.
    #[error(transparent)]
    Confirm(E),
}

/// Forgets the unfinished key store set-ups of the profile at `database_path`
/// whose key store no longer answers, after `confirm` returned `Ok(true)` (no
/// lock held, no password). Asked once per entry spec section 3.15.7 lets go
/// (bound 3.15.5).
///
/// # Errors
/// `Lock`, `Attempts`, `Confirm`.
pub fn forget_key_store_attempts<E: std::error::Error + 'static>(
    database_path: &Path,
    confirm: impl FnOnce(usize) -> Result<bool, E>,
) -> Result<ForgetOutcome, ForgetFailure<E>> {
    forget_through(
        database_path,
        &PlatformFiles,
        T1Store::of_this_target().source(),
        confirm,
    )
}

/// [`forget_key_store_attempts`] through a file-system port and a factor source,
/// so a test can watch the store calls. The product passes `PlatformFiles` and
/// the T1 store of this target inline, in the one function above.
pub(crate) fn forget_through<E: std::error::Error + 'static>(
    database_path: &Path,
    files: &dyn FileSystem,
    source: &dyn FactorSource,
    confirm: impl FnOnce(usize) -> Result<bool, E>,
) -> Result<ForgetOutcome, ForgetFailure<E>> {
    let key_files = KeyFiles::new(database_path, files).map_err(Fault::Attempts)?;
    let candidates = count_candidates(&key_files, database_path)?;
    if candidates == 0 {
        return Ok(ForgetOutcome::NothingToForget);
    }
    if !confirm(candidates).map_err(ForgetFailure::Confirm)? {
        return Ok(ForgetOutcome::Declined);
    }
    let report = forget_confirmed(&key_files, database_path, source)?;
    Ok(ForgetOutcome::Forgot(ForgetReport::of_report(report)))
}

/// Where a call failed before `confirm` or after it, apart from the error of
/// `confirm` itself.
enum Fault {
    /// The lock.
    Lock(KeyProtectionError),
    /// The attempt list, the locator or a write.
    Attempts(StoreError),
}

impl<E: std::error::Error + 'static> From<Fault> for ForgetFailure<E> {
    fn from(fault: Fault) -> Self {
        match fault {
            Fault::Lock(error) => Self::Lock(error),
            Fault::Attempts(error) => Self::Attempts(KeyProtectionError::from(error)),
        }
    }
}

/// Takes the profile lock of `database_path`.
fn lock_of(database_path: &Path) -> Result<ProfileLock, Fault> {
    take_profile_lock(database_path).map_err(Fault::Lock)
}

/// Step 1: how many entries a call could forget now, under the lock, which is
/// released when this returns.
fn count_candidates(key_files: &KeyFiles<'_>, database_path: &Path) -> Result<usize, Fault> {
    let mut lock = lock_of(database_path)?;
    let count = key_files.remove_anyway_preview(&mut lock, &KeyProtectionCharter::mint());
    count.map_err(Fault::Attempts)
}

/// Step 4: the confirmed call, under a fresh lock, with the confirmation value
/// made at this statement and spent by the call.
fn forget_confirmed(
    key_files: &KeyFiles<'_>,
    database_path: &Path,
    source: &dyn FactorSource,
) -> Result<RemoveAnywayReport, Fault> {
    let mut lock = lock_of(database_path)?;
    let confirmation =
        RemoveAnywayConfirmation::confirmed_by_the_user(&KeyProtectionCharter::mint());
    let report = key_files.remove_anyway(
        &mut lock,
        source,
        confirmation,
        &KeyProtectionCharter::mint(),
    );
    report.map_err(Fault::Attempts)
}

#[cfg(test)]
mod tests;
