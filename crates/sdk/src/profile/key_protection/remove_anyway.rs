// SPDX-License-Identifier: AGPL-3.0-only
//! The confirmed remove-anyway of the T1 attempt list, as one SDK entry (spec
//! section 3.15.7, "Remove anyway"; ADR 0008 section 2.10).
//!
//! An entry stays on the attempt list of a profile path until its key store
//! proves its item gone, so a key store that is gone for good leaves the path
//! with pending entries. [`forget_key_store_attempts`] lets the unanswered ones
//! go, after the user confirmed. It is the only product caller of
//! `KeyFiles::remove_anyway`, `KeyFiles::remove_anyway_preview` and of the
//! constructor of the confirmation value; the bans of `crates/sdk/clippy.toml`
//! hold every other site of the crate out, and `pigeon-store` is a dependency of
//! this crate alone, so no other crate can make the call.
//!
//! The order, each step before the next:
//!
//! 1. the profile lock is taken, the count of the entries a call could forget
//!    is read (no store is asked, nothing is written), and the lock is released;
//! 2. a count of 0 ends the call: `confirm` is never called, the lock is not
//!    taken again and the store is not asked;
//! 3. `confirm` is called with the count and no lock held, so a question that
//!    waits for a person blocks no other process;
//! 4. only for `Ok(true)` the lock is taken again, the confirmation value is
//!    made right there, and `KeyFiles::remove_anyway` judges the list again under
//!    the lock. The report carries the counts of that second call, never the
//!    advisory count of the first.
//!
//! `Ok(false)` and `Err` from `confirm` make no confirmation value, take no
//! second lock and write nothing. The caller that asks the user makes the one
//! promise this module cannot check: that `Ok(true)` is the answer of a person.

use std::path::Path;

use pigeon_platform::{
    keystore::{FactorSource, os_keychain_source},
    profile_lock::ProfileLock,
};
use pigeon_store::{
    error::StoreError,
    key_files::{
        FileSystem, KeyFiles, PlatformFiles, RemoveAnywayConfirmation, RemoveAnywayReport,
    },
};

use super::super::{ProfileError, error::take_the_lock, held_lock::HeldLock};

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

impl From<RemoveAnywayReport> for ForgetReport {
    fn from(report: RemoveAnywayReport) -> Self {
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
/// [`ProfileError`] and the error of `confirm`.
#[derive(Debug, thiserror::Error)]
pub enum ForgetError<E: std::error::Error + 'static> {
    /// The profile lock could not be taken: another handle or process holds it
    /// ([`ProfileError::AlreadyOpen`]), the target is refused, or the lock file
    /// cannot be made.
    #[error(transparent)]
    Lock(ProfileError),
    /// The attempt list or the locator of the profile could not be read, or a
    /// write of the call failed (always a [`ProfileError::Store`]). A failed write
    /// leaves every entry of the call in the list.
    #[error(transparent)]
    Attempts(ProfileError),
    /// `confirm` failed: the answer could not be read.
    #[error(transparent)]
    Confirm(E),
}

/// Forgets the unfinished key store set-ups of the profile at `database_path`
/// whose key store no longer answers, after `confirm` returned `Ok(true)`.
///
/// `confirm` gets the count of the entries a call could forget now (at least 1,
/// advisory: the call judges again) and no lock is held while it runs. It reads
/// no password and opens no profile: the profile at the path may not open, or
/// may not exist. The key store of this target is asked once for each entry the
/// rule of spec section 3.15.7 lets go, within the operation bound of spec
/// section 3.15.5 and for at most 8 entries.
///
/// # Errors
///
/// [`ForgetError::Lock`] when the lock is held by another handle or cannot be
/// taken; [`ForgetError::Attempts`] when the list or the locator is unusable or
/// a write failed; [`ForgetError::Confirm`] with the error of `confirm`.
pub fn forget_key_store_attempts<E: std::error::Error + 'static>(
    database_path: &Path,
    confirm: impl FnOnce(usize) -> Result<bool, E>,
) -> Result<ForgetOutcome, ForgetError<E>> {
    forget_through(
        database_path,
        &PlatformFiles,
        &os_keychain_source(),
        confirm,
    )
}

/// [`forget_key_store_attempts`] through a file-system port and a factor source,
/// so a test can watch the store calls. The product passes `PlatformFiles` and
/// `os_keychain_source()` inline, in the one function above.
pub(crate) fn forget_through<E: std::error::Error + 'static>(
    database_path: &Path,
    files: &dyn FileSystem,
    source: &dyn FactorSource,
    confirm: impl FnOnce(usize) -> Result<bool, E>,
) -> Result<ForgetOutcome, ForgetError<E>> {
    let key_files = KeyFiles::new(database_path, files).map_err(Fault::Attempts)?;
    let candidates = count_candidates(&key_files, database_path)?;
    if candidates == 0 {
        return Ok(ForgetOutcome::NothingToForget);
    }
    if !confirm(candidates).map_err(ForgetError::Confirm)? {
        return Ok(ForgetOutcome::Declined);
    }
    let report = forget_confirmed(&key_files, database_path, source)?;
    Ok(ForgetOutcome::Forgot(report.into()))
}

/// Where a call failed before `confirm` or after it, apart from the error of
/// `confirm` itself.
enum Fault {
    /// The lock.
    Lock(ProfileError),
    /// The attempt list, the locator or a write.
    Attempts(StoreError),
}

impl<E: std::error::Error + 'static> From<Fault> for ForgetError<E> {
    fn from(fault: Fault) -> Self {
        match fault {
            Fault::Lock(error) => Self::Lock(error),
            Fault::Attempts(error) => Self::Attempts(ProfileError::from(error)),
        }
    }
}

/// Takes the profile lock of `database_path`.
fn lock_of(database_path: &Path) -> Result<ProfileLock, Fault> {
    match take_the_lock(database_path).map_err(Fault::Lock)? {
        HeldLock::Held(lock) => Ok(lock),
        // The play of a second process in a unit test: it holds nothing.
        #[cfg(test)]
        HeldLock::Shared {} => Err(Fault::Lock(ProfileError::AlreadyOpen)),
    }
}

/// Step 1: how many entries a call could forget now, under the lock, which is
/// released when this returns.
fn count_candidates(key_files: &KeyFiles<'_>, database_path: &Path) -> Result<usize, Fault> {
    let mut lock = lock_of(database_path)?;
    #[expect(
        clippy::disallowed_methods,
        reason = "the one SDK read of the count a confirmed remove-anyway could forget (spec section 3.15.7, Remove anyway, Preview)"
    )]
    let count = key_files.remove_anyway_preview(&mut lock);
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
    #[expect(
        clippy::disallowed_methods,
        reason = "the one mint of the confirmation of a remove-anyway, where the caller's confirm returned true (spec section 3.15.7, Remove anyway, Confirmation)"
    )]
    let confirmation = RemoveAnywayConfirmation::confirmed_by_the_user();
    #[expect(
        clippy::disallowed_methods,
        reason = "the one SDK call of the confirmed remove-anyway, with the T1 store of this target (spec section 3.15.7, Remove anyway)"
    )]
    let report = key_files.remove_anyway(&mut lock, source, confirmation);
    report.map_err(Fault::Attempts)
}

#[cfg(test)]
mod tests;
