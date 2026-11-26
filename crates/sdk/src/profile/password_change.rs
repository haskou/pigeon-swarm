// SPDX-License-Identifier: AGPL-3.0-only
//! `Profile::change_password`: the local password of an open profile (spec flow
//! F05, card PS-023). The work is in `key_protection::change`, the one place that
//! knows how a root key is wrapped; this file only gives the call its public
//! shape and the lock it needs.

use pigeon_store::key_files::{FileSystem, KeyFiles, PlatformFiles};

use super::{Environment, Profile, ProfileError, key_protection};

impl Profile {
    /// Changes the local password of this profile from `current_password` to
    /// `new_password`.
    ///
    /// The current password (and, on a profile protected by the OS credential
    /// store, the factor of the store) is proved again, as [`Profile::authorize`]
    /// does: the root key held in memory since the profile opened is no proof. The
    /// root key itself does not change, so the database, its key and the T1 item
    /// and locator stay as they are; only the wrap in the key file is replaced, by
    /// one atomic write. After it the new password opens the profile through the
    /// new key file, and the old password no longer opens that file.
    ///
    /// A copy of the key file made before the change is another matter: it is
    /// still wrapped under the old password, and the root key and the database key
    /// are the same ones (spec section 3.3, "Changing the password only re-wraps
    /// the root key"). That copy and the old password (and, on a profile protected
    /// by the OS credential store, the factor of the store, which also does not
    /// change) therefore still unwrap the root key and the database key, and open
    /// the database file of the profile, a copy of it made before or after the
    /// change alike. A password change does not revoke a leaked key-file copy: it
    /// does not rotate the root key and does not rekey the database.
    ///
    /// `new_password` is checked against the set-time rules of ADR 0002 section
    /// 2.2 before anything is derived or any store is asked; a new password that
    /// fails them leaves the profile as it was. The same holds for every other
    /// failure before the new key file is in place: nothing is written, nothing
    /// is removed from the OS credential store, and the old password stays valid.
    /// A failure of the final sync of the directory, after the new key file is in
    /// place, returns [`ProfileError::Store`] although the new password is already
    /// valid: after a store error either password may open the profile, so try the
    /// new one before restoring from the seed.
    ///
    /// Argon2id runs for about a second and uses 256 MiB, twice (once for the old
    /// password, once for the new), so call this on a blocking thread, like
    /// [`Profile::open_existing_in`].
    ///
    /// # Errors
    /// [`ProfileError::Protection`] with `WrongPasswordOrFactor` for a wrong
    /// current password or a wrong factor (one error, ADR 0002), and with the
    /// class of the failure (retry or restore, ADR 0008 section 2.3 rule 1) when
    /// the store cannot answer; [`ProfileError::Password`] for a password that
    /// cannot be used; [`ProfileError::PasswordEncoding`] for bytes that are not
    /// UTF-8; [`ProfileError::Store`] when the key file cannot be read or written.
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
            _lock: lock,
            ..
        } = self;
        let files = KeyFiles::with_kdf_cost(database_path, file_system, environment.kdf_cost())?;
        key_protection::change_password(&files, lock, (current, new), environment)
    }
}
