// SPDX-License-Identifier: AGPL-3.0-only
//! The item paths of `pigeon_platform` that `crates/*/clippy.toml` bans (the `file bans`
//! and `attempt bans` blocks),
//! with the signatures the planted uses need. Real resolution of the paths is held
//! by the real workspace (`the_real_workspace_has_no_unexpected_configuration_warning`).

/// `pigeon_platform::key_files`.
pub mod key_files {
    use std::fs::File;
    use std::io;
    use std::path::Path;

    /// A target minted from a lock.
    pub struct KeyFileTarget<'a>(pub &'a ());

    /// A file beside the database.
    #[derive(Clone, Copy)]
    pub enum SiblingFile {
        /// `<db>.rootkey`.
        KeyFile,
    }

    impl SiblingFile {
        /// The suffix as text.
        #[must_use]
        pub fn suffix(self) -> String {
            String::new()
        }
    }

    /// Replaces the file of `target`.
    ///
    /// # Errors
    /// Never.
    pub fn write_atomically(_target: KeyFileTarget<'_>, _bytes: &[u8]) -> io::Result<()> {
        Ok(())
    }

    /// Creates the file of `target`.
    ///
    /// # Errors
    /// Never.
    pub fn create_new_atomically(_target: KeyFileTarget<'_>, _bytes: &[u8]) -> io::Result<()> {
        Ok(())
    }

    /// Removes the file of `target`.
    ///
    /// # Errors
    /// Never.
    pub fn remove(_target: KeyFileTarget<'_>) -> io::Result<()> {
        Ok(())
    }

    /// Creates `path` and returns it open.
    ///
    /// # Errors
    /// Always.
    pub fn create_new_private(_path: &Path) -> io::Result<File> {
        Err(io::Error::other("a stub makes no file"))
    }

    /// Sets the mode of `path` to owner-only.
    ///
    /// # Errors
    /// Never.
    pub fn restrict_to_owner(_path: &Path) -> io::Result<()> {
        Ok(())
    }

    /// A name prepared for a set-up attempt (`pigeon_platform::keystore`).
    pub struct PreparedLocator;

    /// A name of the attempt list.
    pub struct KeyLocator;

    /// A recorded attempt, holding the borrow of the profile lock.
    pub struct RecordedAttempt<'a>(pub &'a mut crate::profile_lock::ProfileLock);

    impl RecordedAttempt<'_> {
        /// The lock the attempt holds, reborrowed.
        pub fn lock_mut(&mut self) -> &mut crate::profile_lock::ProfileLock {
            &mut *self.0
        }
    }

    /// Records `prepared` in the attempt list of `target`.
    ///
    /// # Errors
    /// Always.
    pub fn record_attempt(
        _target: KeyFileTarget<'_>,
        _prepared: PreparedLocator,
    ) -> io::Result<()> {
        Err(io::Error::other("a stub records nothing"))
    }

    /// Drops `names` from the attempt list of `target`.
    ///
    /// # Errors
    /// Never.
    pub fn retire_attempts(_target: KeyFileTarget<'_>, _names: &[KeyLocator]) -> io::Result<()> {
        Ok(())
    }

    /// Lists `name` as superseded in the attempt list of `target`.
    ///
    /// # Errors
    /// Always.
    pub fn record_superseded_name(_target: KeyFileTarget<'_>, _name: &KeyLocator) -> io::Result<()> {
        Err(io::Error::other("a stub lists nothing"))
    }

    /// Drops `names` from the attempt list of `target` for a remove-anyway.
    ///
    /// # Errors
    /// Always.
    pub fn remove_attempts_anyway(_target: KeyFileTarget<'_>, _names: &[KeyLocator]) -> io::Result<()> {
        Err(io::Error::other("a stub drops nothing"))
    }

    /// The promotion of the staging database, minted from a lock.
    pub struct StagingPromotion<'a>(pub &'a ());

    /// Renames the staging database of `promotion`.
    ///
    /// # Errors
    /// Never.
    pub fn promote_staging(_promotion: StagingPromotion<'_>) -> io::Result<()> {
        Ok(())
    }
}

/// `pigeon_platform::profile_lock`.
pub mod profile_lock {
    use crate::key_files::{KeyFileTarget, SiblingFile, StagingPromotion};

    /// The lock of a profile.
    pub struct ProfileLock;

    impl ProfileLock {
        /// A target at a file beside the database.
        pub fn sibling_target(&mut self, _file: SiblingFile) -> KeyFileTarget<'_> {
            KeyFileTarget(&())
        }

        /// A target at the database.
        pub fn database_target(&mut self) -> KeyFileTarget<'_> {
            KeyFileTarget(&())
        }

        /// The promotion of the staging database.
        pub fn staging_promotion(&mut self) -> StagingPromotion<'_> {
            StagingPromotion(&())
        }
    }
}
