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

impl Profile {
    /// Changes the local password from `current_password` to `new_password`,
    /// proving the current one (and the T1 factor) again. Only the key file's
    /// wrap is replaced, by one atomic write: root key and database key stay,
    /// so a key-file copy made before still opens with the old password (ADR
    /// 0002 R9; spec section 3.3).
    ///
    /// # Errors
    /// An error means that this call changed nothing; a write that was not
    /// confirmed is [`PasswordChanged::NotConfirmed`]. `Protection`, `Password`
    /// (with the position of a character the new password cannot hold),
    /// `PasswordEncoding`, `Store`; `LockPoisoned`, after which an earlier
    /// change may have written the new key file.
    pub fn change_password(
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
    ) -> Result<PasswordChanged, ProfileError> {
        let current = password_text(current_password)?;
        let new = password_text(new_password)?;
        let files =
            KeyFiles::with_kdf_cost(&self.database_path, file_system, environment.kdf_cost())?;
        let mut lock = self.lock.lock().map_err(|_| ProfileError::LockPoisoned)?;
        #[cfg(test)]
        gap::change_started();
        let (before, _) = files.read_for_unlock()?;
        let changed = change_password(
            &files,
            &mut **lock,
            &PasswordChange { current, new },
            self.protection,
            &environment.ports(),
        );
        let Err(error) = changed else {
            return Ok(PasswordChanged::Changed);
        };
        match files.read_for_unlock() {
            Ok((after, _)) if after == before => {
                Err(ProfileError::from(error).naming_the_refused_character(new_password))
            }
            // The cause is dropped and never logged: it can name a refused character of the
            // password.
            Ok(_) | Err(_) => Ok(PasswordChanged::NotConfirmed),
        }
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
