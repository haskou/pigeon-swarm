// SPDX-License-Identifier: AGPL-3.0-only
//! The label of the unlock screen, read from the key file before any unlock
//! (ADR 0008 section 2.9): the protection its header claims, unauthenticated.
//!
//! The peek takes no profile lock, asks no credential store, derives no key
//! and writes, moves or removes nothing; the unlock keeps its own read, and
//! its tag decides. Nothing takes a decision from the hint: it only chooses
//! what the screen shows before the user types.

use std::path::Path;

use pigeon_crypto::local_protection::protection::ClaimedProtection;
use pigeon_store::{
    error::{KeyFileError, StoreError},
    key_files::{KeyFiles, PlatformFiles},
};

use crate::profile::{Profile, ProfileError, environment::ProfileEnvironment};

/// What the unlock screen may show before the user types.
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UnlockHint {
    /// The level and mode the key file's header claims. Unauthenticated: an
    /// edited header changes the claim and fails the unlock.
    Claimed(ClaimedProtection),
    /// A key file is there, but the strict read refused it (an unknown kind or
    /// version, a malformed file, a missing locator): the screen shows the
    /// password field and no tier label, never the unlock without a password.
    Unknown,
}

impl Profile {
    /// The unlock-screen label of the profile at `database_path`, from its key
    /// file's cleartext header. It is no proof of anything: only an unlock
    /// says what protects the root key ([`Profile::protection`]).
    ///
    /// # Errors
    /// `Store` with `NoProfile` when there is no key file, with `Io` when it
    /// cannot be read, or with `InvalidPath` for a path no profile can have.
    pub fn unlock_hint_in(
        database_path: &Path,
        environment: &ProfileEnvironment,
    ) -> Result<UnlockHint, ProfileError> {
        let kdf_cost = environment.environment().kdf_cost();
        let files = KeyFiles::with_kdf_cost(database_path, &PlatformFiles, kdf_cost)?;
        match files.read_for_unlock() {
            Ok((key_file, _locator)) => {
                Ok(UnlockHint::Claimed(key_file.root_key.claimed_protection()))
            }
            Err(error @ (StoreError::KeyFile(KeyFileError::NoProfile) | StoreError::Io(_))) => {
                Err(error.into())
            }
            Err(_) => Ok(UnlockHint::Unknown),
        }
    }
}
