// SPDX-License-Identifier: AGPL-3.0-only
//! The checks of the first-run read of a profile (ADR 0008 section 2.3), before
//! anything is created, and the one selection question they and the capability
//! query read: the tier a selection maps to is `tier`'s.

use std::path::Path;

use pigeon_crypto::password::Password;
use pigeon_platform::keystore::{self, hardware_availability, select_first_run_tier};
use pigeon_platform::target_gate::{self, ClearedTarget, TargetRefused};
use pigeon_store::{
    error::{KeyFileError, StoreError},
    key_files::{IncompleteCreation, KeyFiles, PlatformFiles},
};

use super::{
    super::{Environment, ProfileError},
    tier::{FirstRunChoice, first_run_tier},
};

/// The selection of a first run: what the hardware answer and, when the
/// hardware is `Absent`, one `available` question to the T1 store of
/// `environment` give. The one product question of the selection; the first
/// run and the capability query both read it, and both map it through
/// [`super::tier::tier_of`].
pub(super) fn selection(environment: &Environment) -> keystore::FirstRunTier {
    let store = environment.os_keychain();
    #[expect(
        clippy::disallowed_methods,
        reason = "the one product question of the first-run selection to the T1 store (ADR 0008 section 2.3 rule 3)"
    )]
    let selected = select_first_run_tier(hardware_availability(), || store.available());
    selected
}

/// The checks of [`Profile::check_new_in`]: a target the platform admits, no
/// profile or database file at `database_path`, a password that can be set,
/// then the selection (the store is asked `available` only). Takes no profile
/// lock and removes nothing: a key file beside the staging database of its own
/// creation is no profile here; the creation decides on its own read.
pub(in crate::profile) fn check_first_run(
    database_path: &Path,
    password: &[u8],
    environment: &Environment,
    choice: FirstRunChoice,
) -> Result<(), ProfileError> {
    check_first_run_after(
        target_gate::clear_this_build(),
        database_path,
        password,
        environment,
        choice,
    )
}

/// [`check_first_run`] with the clearance of the target given: the refusal is
/// the first statement, before the password is read, before the key file or
/// the database is looked at and before the credential store is asked.
fn check_first_run_after(
    clearance: Result<ClearedTarget, TargetRefused>,
    database_path: &Path,
    password: &[u8],
    environment: &Environment,
    choice: FirstRunChoice,
) -> Result<(), ProfileError> {
    let _cleared = clearance.map_err(ProfileError::TargetRefused)?;
    let typed = std::str::from_utf8(password).map_err(|_| ProfileError::PasswordEncoding)?;
    let files = KeyFiles::with_kdf_cost(database_path, &PlatformFiles, environment.kdf_cost())?;
    let leftover_key_file = matches!(
        files.find_incomplete_creation(),
        Ok(IncompleteCreation::KeyFileBesideItsStaging)
    );
    if !leftover_key_file {
        match files.read_for_unlock() {
            Ok(_) => return Err(ProfileError::AlreadyExists),
            Err(StoreError::KeyFile(KeyFileError::NoProfile)) => {}
            Err(error) => return Err(error.into()),
        }
    }
    if database_path.exists() {
        return Err(ProfileError::AlreadyExists);
    }
    Password::for_set(typed)?;
    first_run_tier(environment, choice).map(|_| ())
}

#[cfg(test)]
mod target_tests;
