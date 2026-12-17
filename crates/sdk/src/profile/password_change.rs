// SPDX-License-Identifier: AGPL-3.0-only
//! Changing the local password (spec section 3.3; ADR 0002).

use pigeon_key_protection::change::{PasswordChange, change_password};
use pigeon_store::key_files::{FileSystem, KeyFiles, PlatformFiles};

use super::{Environment, Profile, ProfileError};

impl Profile {
    /// Changes the local password from `current_password` to `new_password`,
    /// proving the current one (and the T1 factor) again. Only the key file's
    /// wrap is replaced, by one atomic write: root key and database key stay,
    /// so a key-file copy made before still opens with the old password (ADR
    /// 0002 R9; spec section 3.3).
    ///
    /// # Errors
    /// `Protection`, `Password` (with the position of a character the new
    /// password cannot hold), `PasswordEncoding`, `Store` (after the final
    /// sync error try the new password first).
    pub fn change_password(
        &mut self,
        current_password: &[u8],
        new_password: &[u8],
    ) -> Result<(), ProfileError> {
        // At the cost the profile was opened at: the old wrap is read and the
        // new one written under the same policy (no switch while it is open).
        let environment = Environment::without_raise().with_kdf_cost(self.kdf_cost);
        self.change_password_in(current_password, new_password, &PlatformFiles, &environment)
    }

    /// As [`Profile::change_password`], over the given file system and platform
    /// environment: a test passes a file system that fails the write.
    pub(crate) fn change_password_in(
        &mut self,
        current_password: &[u8],
        new_password: &[u8],
        file_system: &dyn FileSystem,
        environment: &Environment,
    ) -> Result<(), ProfileError> {
        let current =
            std::str::from_utf8(current_password).map_err(|_| ProfileError::PasswordEncoding)?;
        let new = std::str::from_utf8(new_password).map_err(|_| ProfileError::PasswordEncoding)?;
        // Destructured with a rename: reading `_lock` trips `used_underscore_binding`.
        let Self {
            database_path,
            protection,
            _lock: lock,
            ..
        } = self;
        let files = KeyFiles::with_kdf_cost(database_path, file_system, environment.kdf_cost())?;
        change_password(
            &files,
            lock,
            &PasswordChange { current, new },
            *protection,
            &environment.ports(),
        )
        .map_err(|error| ProfileError::from(error).naming_the_refused_character(new_password))
    }
}
