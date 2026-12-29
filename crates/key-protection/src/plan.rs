// SPDX-License-Identifier: AGPL-3.0-only
//! The checks of the first-run read of a profile (ADR 0008 section 2.3), before
//! anything is created, and the one selection question they and the capability
//! query read: the tier a selection maps to is `tier`'s.

use std::path::Path;

use pigeon_crypto::{
    local_protection::{check_memory_for_new_wrap, protection::ProtectionLevel},
    password::Password,
};
use pigeon_platform::keystore::{self, FirstRunTier, hardware_availability, select_first_run_tier};
use pigeon_platform::target_gate::{self, ClearedTarget, TargetRefused};
use pigeon_store::{
    error::{KeyFileError, StoreError},
    key_files::{IncompleteCreation, KeyFiles, PlatformFiles},
};

use crate::{
    error::KeyProtectionError,
    password::password_text,
    ports::Ports,
    tier::{FirstRunChoice, ResolvedTier, first_run_tier, tier_of},
};

/// The selection of a first run: what the answer of the security chip of `ports`
/// and, when that is `Absent`, one `available` question to its T1 store give. The one product
/// question of the selection; the first run and the capability query both read it, and both map
/// it through [`tier_of`](crate::tier::tier_of).
pub(crate) fn selection(ports: &Ports<'_>) -> keystore::FirstRunTier {
    let store = ports.os_keychain.source();
    select_first_run_tier(hardware_availability(ports.security_chip.source()), || {
        store.available()
    })
}

/// The level a first run writes by default, as the selection of this moment
/// gives it, or `None` when a chip or a store that may be there cannot answer now
/// (the user retries; no lower level is offered). Asks the T1 store at most once,
/// makes no key that is kept and writes nothing.
#[must_use]
pub fn offered_level(ports: &Ports<'_>) -> Option<ProtectionLevel> {
    offered_level_of(selection(ports))
}

/// The offer of `selected`, through the one rule of the first run ([`tier_of`]
/// under `FollowSelection`).
fn offered_level_of(selected: FirstRunTier) -> Option<ProtectionLevel> {
    match tier_of(selected, FirstRunChoice::FollowSelection).ok()? {
        ResolvedTier::Hardware => Some(ProtectionLevel::Hardware),
        ResolvedTier::OsKeychain => Some(ProtectionLevel::SystemLogin),
        ResolvedTier::PasswordOnly => Some(ProtectionLevel::PasswordOnly),
    }
}

/// The checks before a first run creates a profile: a target the platform
/// admits, no profile or database file at `database_path`, a password that can
/// be set, enough free memory for the wrap a creation writes (the reading only:
/// nothing is allocated or derived), then the selection (the store is asked
/// `available` only, and not on a refusal for memory). Takes no
/// profile lock and removes nothing: a key file beside the staging database of
/// its own creation is no profile here; the creation decides on its own read.
///
/// # Errors
/// `TargetRefused`, `PasswordEncoding`, `AlreadyExists`, `Password`, `Store`,
/// `Protection` with the `NotEnoughMemory` of the memory check, and the
/// temporary `Protection` of the selection.
pub fn check_first_run(
    database_path: &Path,
    password: &[u8],
    ports: &Ports<'_>,
    choice: FirstRunChoice,
) -> Result<(), KeyProtectionError> {
    check_first_run_after(
        target_gate::clear_this_build(),
        database_path,
        password,
        ports,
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
    ports: &Ports<'_>,
    choice: FirstRunChoice,
) -> Result<(), KeyProtectionError> {
    let _cleared = clearance.map_err(KeyProtectionError::TargetRefused)?;
    let typed = password_text(password)?;
    let files = KeyFiles::with_kdf_cost(database_path, &PlatformFiles, ports.kdf_cost)?;
    let leftover_key_file = matches!(
        files.find_incomplete_creation(),
        Ok(IncompleteCreation::KeyFileBesideItsStaging)
    );
    if !leftover_key_file {
        match files.read_for_unlock() {
            Ok(_) => return Err(KeyProtectionError::AlreadyExists),
            Err(StoreError::KeyFile(KeyFileError::NoProfile)) => {}
            Err(error) => return Err(error.into()),
        }
    }
    if database_path.exists() {
        return Err(KeyProtectionError::AlreadyExists);
    }
    Password::for_set(typed)?;
    ports.with(check_memory_for_new_wrap)?;
    first_run_tier(ports, choice).map(|_| ())
}

#[cfg(test)]
mod target_tests;

#[cfg(test)]
mod offer_tests {
    use pigeon_platform::keystore::TemporaryReason;

    use super::{FirstRunTier, ProtectionLevel, offered_level_of};

    const REASONS: [TemporaryReason; 3] = [
        TemporaryReason::StoreLocked,
        TemporaryReason::ServiceUnavailable,
        TemporaryReason::Unclassified,
    ];

    #[test]
    fn a_tier_the_first_run_gives_is_the_default_and_nothing_else_is() {
        for (selected, level) in [
            (FirstRunTier::Hardware, ProtectionLevel::Hardware),
            (FirstRunTier::OsKeychain, ProtectionLevel::SystemLogin),
            (FirstRunTier::PasswordOnly, ProtectionLevel::PasswordOnly),
        ] {
            assert_eq!(offered_level_of(selected), Some(level));
        }
    }

    #[test]
    fn a_store_that_cannot_answer_is_the_retry_never_a_default() {
        for reason in REASONS {
            assert_eq!(
                offered_level_of(FirstRunTier::Retry(reason)),
                None,
                "{reason:?}"
            );
        }
    }
}
