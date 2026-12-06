// SPDX-License-Identifier: AGPL-3.0-only
//! Whether a profile is made at a path, asked without the password.
//!
//! A command that opens a profile reads its password first, and a password may
//! come from a standard input that never ends. A path without a profile is
//! refused before any of that: [`Profile::exists_in`] asks the target gate
//! first (a refused target reads nothing), judges the profile directory, then
//! reads the key file (`<db>.rootkey`, the one place that decides a profile is
//! there) and, when the key file names a second factor, its locator, which a
//! well-formed profile needs. It takes no lock, derives no key and writes
//! nothing.

use std::path::Path;

use pigeon_platform::target_gate::{self, ClearedTarget, TargetRefused};
use pigeon_store::{
    error::{KeyFileError, StoreError},
    key_files::{KeyFiles, PlatformFiles},
};

use super::{Profile, ProfileError, environment::ProfileEnvironment};

impl Profile {
    /// Whether a profile is made at `database_path`: `true` when its key file
    /// (and the locator it names) is there and well formed at the Argon2id
    /// cost of `environment`. A target the platform does not admit is refused
    /// first, before any file is looked at. The directory is judged next, as
    /// the profile lock judges it, so no file of a profile is read in a
    /// directory or on a volume another user may change or read
    /// (`KeyFiles::check_profile_directory`). The key file is only read, never
    /// unlocked.
    ///
    /// # Errors
    /// [`ProfileError::TargetRefused`] on a target the platform does not
    /// admit; `ProfileError::Store` for the refusals of `open_existing_in`
    /// before the password, the refusal of the directory among them.
    pub fn exists_in(
        database_path: &Path,
        environment: &ProfileEnvironment,
    ) -> Result<bool, ProfileError> {
        exists_in_after(target_gate::clear_this_build(), database_path, environment)
    }
}

/// [`Profile::exists_in`] with the clearance of the target given: the refusal
/// is the first statement, before the directory is judged and before the key
/// file is read.
pub(in crate::profile) fn exists_in_after(
    clearance: Result<ClearedTarget, TargetRefused>,
    database_path: &Path,
    environment: &ProfileEnvironment,
) -> Result<bool, ProfileError> {
    let _cleared = clearance.map_err(ProfileError::TargetRefused)?;
    let files = KeyFiles::with_kdf_cost(
        database_path,
        &PlatformFiles,
        environment.environment().kdf_cost(),
    )?;
    files.check_profile_directory()?;
    match files.read_for_unlock() {
        Ok(_) => Ok(true),
        Err(StoreError::KeyFile(KeyFileError::NoProfile)) => Ok(false),
        Err(error) => Err(error.into()),
    }
}
