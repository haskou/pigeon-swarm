// SPDX-License-Identifier: AGPL-3.0-only
//! Changing the local password of an open profile (spec section 3.3; ADR 0002; the three answers:
//! ADR 0008 section 2.10).

use pigeon_key_protection::{
    change::{PasswordChange, change_password},
    password::password_text,
};
use pigeon_store::key_files::{FileSystem, KeyFiles, PlatformFiles};

use super::{Environment, Profile, ProfileError};

/// How a change of the password ended when it was not refused. A refusal is an error, and it means
/// that nothing was changed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[must_use]
#[expect(
    clippy::exhaustive_enums,
    reason = "the two ends of a change that was not refused, each its own text; a front end lists both and takes no wildcard"
)]
pub enum PasswordChanged {
    /// The key file opens with the new password only.
    Changed,
    /// The change ended with an error and the key file is another one than before, or it cannot be
    /// read, so the new one may be in place. The key file opens with exactly one of the two
    /// passwords: try the new one first, then the old one.
    NotConfirmed,
}

/// Why a change of the password gave an error, told apart by what the key file holds afterwards.
pub(crate) enum ChangeFailure {
    /// The key file is the one it was: the old password stays the one that opens the profile.
    NothingChanged(ProfileError),
    /// The key file is another one than before, or it cannot be read, so the write may have
    /// happened.
    NotConfirmed(ProfileError),
}

impl ChangeFailure {
    /// The error alone, for a caller that tells the user to try the new password first after any
    /// failure of the store.
    pub(crate) fn into_error(self) -> ProfileError {
        match self {
            Self::NothingChanged(error) | Self::NotConfirmed(error) => error,
        }
    }

    /// The answer of the handle: an error only when nothing was changed.
    pub(crate) fn into_answer(self) -> Result<PasswordChanged, ProfileError> {
        match self {
            Self::NothingChanged(error) => Err(error),
            Self::NotConfirmed(_) => Ok(PasswordChanged::NotConfirmed),
        }
    }
}

impl From<ProfileError> for ChangeFailure {
    /// A refusal before the change started.
    fn from(error: ProfileError) -> Self {
        Self::NothingChanged(error)
    }
}

impl Profile {
    /// Changes the local password from `current_password` to `new_password`,
    /// proving the current one (and the T1 factor) again. Only the key file's
    /// wrap is replaced, by one atomic write: root key and database key stay,
    /// so a key-file copy made before still opens with the old password (ADR
    /// 0002 R9; spec section 3.3).
    ///
    /// # Errors
    /// `Protection`, `Password` (with the position of a character the new
    /// password cannot hold), `PasswordEncoding`, `LockPoisoned`, `Store` (after the final
    /// sync error try the new password first).
    pub fn change_password(
        &self,
        current_password: &[u8],
        new_password: &[u8],
    ) -> Result<(), ProfileError> {
        self.change_password_in(
            current_password,
            new_password,
            &PlatformFiles,
            &self.confirmation_environment(),
        )
        .map_err(ChangeFailure::into_error)
    }

    /// As [`Profile::change_password`], for the handle: an error means that nothing was changed,
    /// and a write that was not confirmed is an answer of its own.
    ///
    /// # Errors
    /// As [`Profile::change_password`], only when the key file is the one it was.
    pub(crate) fn change_password_telling_the_end(
        &self,
        current_password: &[u8],
        new_password: &[u8],
    ) -> Result<PasswordChanged, ProfileError> {
        self.change_password_in(
            current_password,
            new_password,
            &PlatformFiles,
            &self.confirmation_environment(),
        )
        .map_or_else(ChangeFailure::into_answer, |()| {
            Ok(PasswordChanged::Changed)
        })
    }

    /// The one body of every change, over the given file system and platform environment: a test
    /// passes a file system that fails. The lock of the profile is held from the first read of the
    /// key file to the last, so no other change runs in between and what is compared after an
    /// error is what this change left.
    pub(crate) fn change_password_in(
        &self,
        current_password: &[u8],
        new_password: &[u8],
        file_system: &dyn FileSystem,
        environment: &Environment,
    ) -> Result<(), ChangeFailure> {
        let current = password_text(current_password).map_err(ProfileError::from)?;
        let new = password_text(new_password).map_err(ProfileError::from)?;
        let files =
            KeyFiles::with_kdf_cost(&self.database_path, file_system, environment.kdf_cost())
                .map_err(ProfileError::from)?;
        let mut lock = self.lock.lock().map_err(|_| ProfileError::LockPoisoned)?;
        #[cfg(test)]
        gap::change_started();
        let (before, _) = files.read_for_unlock().map_err(ProfileError::from)?;
        change_password(
            &files,
            &mut **lock,
            &PasswordChange { current, new },
            self.protection,
            &environment.ports(),
        )
        .map_err(|error| {
            let error = ProfileError::from(error).naming_the_refused_character(new_password);
            match files.read_for_unlock() {
                Ok((after, _)) if after == before => ChangeFailure::NothingChanged(error),
                Ok(_) | Err(_) => ChangeFailure::NotConfirmed(error),
            }
        })
    }
}

#[cfg(test)]
pub(crate) mod gap {
    //! The test hook of a change that started: it holds the lock and has read nothing yet.

    use crate::hook_slot::{self, Armed, Hook, HookSlot};

    thread_local! {
        static CHANGE_STARTED: HookSlot<Hook> = const { hook_slot::empty() };
    }

    /// Makes the next change of the password on this thread run `hook` once it holds the lock.
    pub(crate) fn when_a_change_starts(hook: impl FnMut() + 'static) -> Armed<Hook> {
        hook_slot::arm(&CHANGE_STARTED, Box::new(hook))
    }

    /// Runs the hook armed by [`when_a_change_starts`], once.
    pub(super) fn change_started() {
        hook_slot::run_once(&CHANGE_STARTED, |mut hook| hook());
    }
}
