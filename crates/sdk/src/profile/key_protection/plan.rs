// SPDX-License-Identifier: AGPL-3.0-only
//! The tier of a first run (ADR 0008 section 2.3 rule 3; holder SL-HOLD-PS959
//! H4 to H7 and SL-HOLD-PS959-r3 A3 and A6), and the tier a key file names
//! (holder H11).
//!
//! T0 if the hardware adapter of this target reports a key (none does until
//! cards PS-094 to PS-096: `hardware_availability` answers `Absent`), else T1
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

use super::super::{Environment, Profile, ProfileError, environment::DraftEnvironment};

/// What a first run does when the OS credential store cannot answer now (ADR
/// 0008 section 2.3 rules 1 and 3; holder SL-HOLD-PS959-r3 A3).
///
/// An explicit input of the caller, never derived from an error: it has no
/// `Default`, is parsed from no text and is made from no error, so a caller
/// that does not name it cannot get the password-only tier on a machine whose
/// store answers. The entries that take no choice follow the selection.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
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

/// The tier of a first run under `choice`, asking the T1 store of
/// `environment` once (`available`) when the hardware answer is `Absent`.
///
/// # Errors
///
/// [`ProfileError::Protection`] with a temporary factor error: `WrongAdapter`
/// when the hardware reports a key (no T0 adapter is built yet, so nothing is
/// made and T1 is not asked), and the reason of a store that cannot answer when
/// `choice` follows the selection.
pub(crate) fn first_run_tier(
    environment: &Environment,
    choice: FirstRunChoice,
) -> Result<FirstRunTier, ProfileError> {
    let store = environment.os_keychain();
    #[expect(
        clippy::disallowed_methods,
        reason = "the one product question of the first-run selection to the T1 store (card PS-959, holder SL-HOLD-PS959-r3 A1)"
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

/// The checks of [`Profile::check_new_with_choice`]: a target the platform
/// admits ([`target_gate`]), no profile and no database file at
/// `database_path`, a password that can be set, then the selection (the store
/// is asked `available` only, nothing is prepared or cleaned up, so a client
/// refuses before it shows a seed no profile can hold).
///
/// The one read of a profile that takes no profile lock, so it asks for the
/// clearance of the target itself, and removes nothing: a key file beside the
/// staging database of its own creation (an incomplete creation, by the one
/// predicate `KeyFiles::find_incomplete_creation`) is no profile here, since the
/// creation clears it under its lock; the creation reads the files again and
/// decides on its own read.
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

/// The temporary factor error of `reason`: the user retries (section 2.3 rule
/// 1), nothing is sent to the seed.
pub(super) const fn temporary(reason: TemporaryReason) -> ProfileError {
    ProfileError::Protection(LocalProtectionError::Factor(FactorError::Temporary(reason)))
}

impl Profile {
    /// As [`Profile::check_new`], with the caller's first-run choice: the check
    /// also asks the OS credential store whether it answers (ADR 0008 section
    /// 2.3 rule 3), so a client that follows the selection refuses before it
    /// shows a seed, and one that took the password-only choice goes on.
    ///
    /// # Errors
    /// As [`Profile::check_new`], and [`ProfileError::Protection`] with a
    /// temporary factor error when the store cannot answer now and `choice`
    /// follows the selection (show the retry text of ADR 0008 section 2.3 rule
    /// 1, [`ProfileError::key_store_class`]).
    pub fn check_new_with_choice(
        database_path: &Path,
        password: &[u8],
        choice: FirstRunChoice,
    ) -> Result<(), ProfileError> {
        Self::check_new_with_choice_in(
            database_path,
            password,
            choice,
            &DraftEnvironment::for_open(),
        )
    }

    /// As [`Profile::check_new_with_choice`], in `environment`: a key file
    /// already at `database_path` is read at the Argon2id cost of
    /// `environment` (as [`Profile::open_or_create_in`]), and the T1 store
    /// asked is the one of `environment`.
    ///
    /// # Errors
    /// As [`Profile::check_new_with_choice`]. At the product cost
    /// ([`KdfCost::PRODUCTION`](pigeon_crypto::kdf::cost::KdfCost::PRODUCTION))
    /// a key file written at the test cost is refused as a malformed key file
    /// ([`ProfileError::Store`]).
    pub fn check_new_with_choice_in(
        database_path: &Path,
        password: &[u8],
        choice: FirstRunChoice,
        environment: &DraftEnvironment,
    ) -> Result<(), ProfileError> {
        check_first_run(database_path, password, environment.environment(), choice)
    }

    /// How the root key of this profile is protected, read from its key file
    /// again (never from a selection): what the client tells the user (the T1
    /// notice, the persistent T2 banner; ADR 0008 section 2.3 rules 5 and 6).
    ///
    /// # Errors
    /// [`ProfileError::Store`] when the key file cannot be read, and
    /// [`ProfileError::Protection`] with `WrongAdapter` for a kind this build
    /// does not write.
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

    const CHOICES: [FirstRunChoice; 2] = [
        FirstRunChoice::FollowSelection,
        FirstRunChoice::PasswordOnlyIfStoreCannotAnswer,
    ];

    fn is_temporary(result: &Result<FirstRunTier, ProfileError>, reason: TemporaryReason) -> bool {
        matches!(
            result,
            Err(ProfileError::Protection(LocalProtectionError::Factor(
                FactorError::Temporary(answered)
            ))) if *answered == reason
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
