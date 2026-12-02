// SPDX-License-Identifier: AGPL-3.0-only
//! Whether a profile is made at a path, asked without the password.
//!
//! A command that opens a profile reads its password first, and a password may
//! come from a standard input that never ends. A path without a profile is
//! refused before any of that: [`Profile::exists_in`] reads the key file
//! (`<db>.rootkey`, the one place that decides a profile is there) and nothing
//! else. It takes no lock, derives no key and writes nothing.

use std::path::Path;

use pigeon_store::{
    error::{KeyFileError, StoreError},
    key_files::{KeyFiles, PlatformFiles},
};

use super::{Profile, ProfileError, environment::ProfileEnvironment};

impl Profile {
    /// Whether a profile is made at `database_path`: `true` when its key file
    /// is there and well formed at the Argon2id cost of `environment`. The key
    /// file is only read, never unlocked.
    ///
    /// # Errors
    /// `ProfileError::Store` for the refusals of `open_existing_in` before the
    /// password.
    pub fn exists_in(
        database_path: &Path,
        environment: &ProfileEnvironment,
    ) -> Result<bool, ProfileError> {
        let files = KeyFiles::with_kdf_cost(
            database_path,
            &PlatformFiles,
            environment.environment().kdf_cost(),
        )?;
        match files.read_for_unlock() {
            Ok(_) => Ok(true),
            Err(StoreError::KeyFile(KeyFileError::NoProfile)) => Ok(false),
            Err(error) => Err(error.into()),
        }
    }
}
