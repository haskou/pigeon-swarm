// SPDX-License-Identifier: AGPL-3.0-only
//! The tier of a first run (ADR 0008 section 2.3 rule 3), and the tier a key
//! file names (ADR 0008 section 2.3 table).
//!
//! T0 if the hardware adapter of this target reports a key (none does until the
//! hardware adapters are built: `hardware_availability` answers `Absent`), else T1
//! if the OS credential store answers, else T2. A store that may be there but
//! cannot answer now never selects a lower tier by itself: only the explicit
//! [`FirstRunChoice::PasswordOnlyIfStoreCannotAnswer`] of the caller does, and
//! only on such an answer (a healthy store stays T1, an absent one T2).

use std::path::Path;

use pigeon_crypto::{error::LocalProtectionError, factor::FactorError, password::Password};
use pigeon_platform::keystore::{
    self, FactorKind, TemporaryReason, hardware_availability, select_first_run_tier,
};
use pigeon_platform::target_gate::{self, ClearedTarget, TargetRefused};
use pigeon_store::{
    error::{KeyFileError, StoreError},
    key_files::{IncompleteCreation, KeyFiles, PlatformFiles},
};

use super::super::{Environment, Profile, ProfileError};
use crate::error::ProtectionCause;

/// What a first run does when the OS credential store cannot answer now (ADR
/// 0008 section 2.3 rules 1 and 3). An explicit input of the caller, never
/// derived from an error: no `Default`, no parse, so a caller that does not
/// name it cannot get the password-only tier on a machine whose store answers.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[expect(
    clippy::exhaustive_enums,
    reason = "the two choices of the first run (follow the selection, or password only if the store cannot answer)"
)]
pub enum FirstRunChoice {
    /// Follow the selection: a store that cannot answer now is a temporary
    /// error, the user retries, and nothing is written but the record of the
    /// attempt.
    FollowSelection,
    /// The user chose the password-only tier (T2) for the case that the store
    /// cannot answer now: a temporary failure of the T1 set-up that wrote
    /// nothing but the record of its attempt creates a T2 profile in the same
    /// call. A store that answers stays T1, a machine without one T2, and once
    /// the T1 key file began to be written there is no fallback.
    PasswordOnlyIfStoreCannotAnswer,
}

/// How the root key of a profile is protected, as its key file names it (ADR
/// 0008 section 2.3 table), never as a selection would choose it now.
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeyProtection {
    /// Tier T1: the password and a random value in the OS credential store.
    /// The client shows the T1 notice at creation (section 2.3 rule 5).
    OsKeychain,
    /// Tier T2: the password alone, under Argon2id. The client shows the
    /// persistent T2 banner at creation and at every open (section 2.3 rule 6).
    PasswordOnly,
}

/// The tier a first run writes: what the selection and the choice gave.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum FirstRunTier {
    /// T1, through the attempt list and the OS credential store.
    OsKeychain,
    /// T2, password only.
    PasswordOnly,
}

/// The tier of a first run under `choice`, asking the T1 store of `environment`
/// once (`available`) when the hardware answer is `Absent`. Errors:
/// `Protection` with a temporary factor error: `WrongAdapter` when the hardware
/// reports a key (no T0 adapter is built), or the reason of a store that cannot
/// answer.
pub(crate) fn first_run_tier(
    environment: &Environment,
    choice: FirstRunChoice,
) -> Result<FirstRunTier, ProfileError> {
    let store = environment.os_keychain();
    #[expect(
        clippy::disallowed_methods,
        reason = "the one product question of the first-run selection to the T1 store (ADR 0008 section 2.3 rule 3)"
    )]
    let selected = select_first_run_tier(hardware_availability(), || store.available());
    tier_of(selected, choice)
}

/// The tier `selected` gives under `choice`. The choice acts only on a store
/// that cannot answer: never on a hardware key, never on a store that answered.
fn tier_of(
    selected: keystore::FirstRunTier,
    choice: FirstRunChoice,
) -> Result<FirstRunTier, ProfileError> {
    match selected {
        keystore::FirstRunTier::Hardware => Err(temporary(TemporaryReason::WrongAdapter)),
        keystore::FirstRunTier::OsKeychain => Ok(FirstRunTier::OsKeychain),
        keystore::FirstRunTier::PasswordOnly => Ok(FirstRunTier::PasswordOnly),
        keystore::FirstRunTier::Retry(reason) => match choice {
            FirstRunChoice::PasswordOnlyIfStoreCannotAnswer => Ok(FirstRunTier::PasswordOnly),
            FirstRunChoice::FollowSelection => Err(temporary(reason)),
        },
    }
}

/// The checks of [`Profile::check_new_in`]: a target the platform admits, a
/// directory that can hold owner-only files (`KeyFiles::check_profile_directory`,
/// before any file is read), no profile or database file at `database_path`,
/// a password that can be set,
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
    // The directory must be able to hold owner-only files (a volume that keeps owners, a directory
    // no other user can change and, on macOS, no access control entry that grants another user
    // access), asked before any file of the profile is read and before anything is shown: the
    // creation refuses such a directory too, but only after the seed was shown.
    files.check_profile_directory()?;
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

/// The temporary factor error of `reason`: the user retries (section 2.3 rule
/// 1), nothing is sent to the seed.
pub(super) const fn temporary(reason: TemporaryReason) -> ProfileError {
    ProfileError::Protection(ProtectionCause(LocalProtectionError::Factor(
        FactorError::Temporary(reason),
    )))
}

impl Profile {
    /// How the root key of this profile is protected, read from its key file
    /// again (never from a selection): what the client tells the user (ADR 0008
    /// section 2.3 rules 5 and 6).
    ///
    /// # Errors
    /// `Store`, `Protection` (`WrongAdapter` for a kind this build does not
    /// write).
    pub fn key_protection(&self) -> Result<KeyProtection, ProfileError> {
        // At the cost the profile was opened at, like every other read of its
        // key files.
        let (key_file, _locator) =
            KeyFiles::with_kdf_cost(&self.database_path, &PlatformFiles, self.kdf_cost)?
                .read_for_unlock()?;
        match FactorKind::from_id(key_file.factor_kind()) {
            Some(FactorKind::OsKeychain) => Ok(KeyProtection::OsKeychain),
            Some(FactorKind::None) => Ok(KeyProtection::PasswordOnly),
            _ => Err(temporary(TemporaryReason::WrongAdapter)),
        }
    }
}

#[cfg(test)]
mod target_tests;

#[cfg(test)]
mod tests {
    use pigeon_crypto::{error::LocalProtectionError, factor::FactorError};
    use pigeon_platform::keystore::{self, TemporaryReason};

    use super::{FirstRunChoice, FirstRunTier, ProfileError, tier_of};
    use crate::error::ProtectionCause;

    const CHOICES: [FirstRunChoice; 2] = [
        FirstRunChoice::FollowSelection,
        FirstRunChoice::PasswordOnlyIfStoreCannotAnswer,
    ];

    fn is_temporary(result: &Result<FirstRunTier, ProfileError>, reason: TemporaryReason) -> bool {
        matches!(
            result,
            Err(ProfileError::Protection(ProtectionCause(LocalProtectionError::Factor(
                FactorError::Temporary(answered)
            )))) if *answered == reason
        )
    }

    #[test]
    fn a_hardware_key_is_wrong_adapter_whatever_the_choice() {
        for choice in CHOICES {
            let tier = tier_of(keystore::FirstRunTier::Hardware, choice);
            assert!(
                is_temporary(&tier, TemporaryReason::WrongAdapter),
                "{choice:?}"
            );
        }
    }

    #[test]
    fn a_store_that_answered_gives_its_tier_whatever_the_choice() {
        for choice in CHOICES {
            assert!(matches!(
                tier_of(keystore::FirstRunTier::OsKeychain, choice),
                Ok(FirstRunTier::OsKeychain)
            ));
            assert!(matches!(
                tier_of(keystore::FirstRunTier::PasswordOnly, choice),
                Ok(FirstRunTier::PasswordOnly)
            ));
        }
    }

    #[test]
    fn a_store_that_cannot_answer_is_temporary_unless_the_caller_chose_password_only() {
        let reason = TemporaryReason::StoreLocked;
        let followed = tier_of(
            keystore::FirstRunTier::Retry(reason),
            FirstRunChoice::FollowSelection,
        );
        let chosen = tier_of(
            keystore::FirstRunTier::Retry(reason),
            FirstRunChoice::PasswordOnlyIfStoreCannotAnswer,
        );

        assert!(is_temporary(&followed, reason));
        assert!(matches!(chosen, Ok(FirstRunTier::PasswordOnly)));
    }
}
