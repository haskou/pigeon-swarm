// SPDX-License-Identifier: AGPL-3.0-only
//! The mode of the key files (ADR 0008 section 2.10): a key file whose mode is
//! wider than owner-only is reported and set back, never refused. Split from
//! the parent module so each file has one responsibility.

use std::path::PathBuf;

use super::{KIND_NONE, KeyFiles};
use crate::error::StoreError;

impl KeyFiles<'_> {
    /// The key files of `kind` (the key file, then the locator of `kind`, if
    /// the kind has one), each with whether it is owner-only at this moment.
    ///
    /// A mode that cannot be read is the error of that path alone, and the
    /// other paths are still checked: a key file removed between the read and
    /// the check is reported by the caller, not turned into a refused unlock
    /// (ADR 0008 section 2.10 "reported, not refused"; PS-248 review finding 1).
    #[must_use]
    pub fn owner_only_modes(&self, kind: u8) -> Vec<(PathBuf, Result<bool, StoreError>)> {
        self.owner_only_paths(kind)
            .into_iter()
            .map(|path| {
                let owner_only = self.files.is_owner_only(&path).map_err(StoreError::from);
                (path, owner_only)
            })
            .collect()
    }

    /// Sets the key file and the locator of `kind` back to owner-only (0600 on
    /// unix; nothing elsewhere). Called only after a successful unlock under
    /// that kind (ADR 0008 section 2.10); a failure changes no content.
    ///
    /// Every path is attempted even when one fails, so a key file whose mode
    /// cannot be changed does not leave the locator of its kind wide; the
    /// first error is returned after the last attempt (PS-248 review finding 2).
    ///
    /// # Errors
    ///
    /// [`StoreError::Io`] when a mode cannot be changed.
    pub fn restrict_to_owner(&self, kind: u8) -> Result<(), StoreError> {
        let mut first_error = None;
        for path in self.owner_only_paths(kind) {
            if let Err(error) = self.files.restrict_to_owner(&path) {
                first_error.get_or_insert_with(|| StoreError::from(error));
            }
        }
        match first_error {
            Some(error) => Err(error),
            None => Ok(()),
        }
    }

    /// The files this profile keeps owner-only: `<db>.rootkey` and, for a kind
    /// that has one, its locator.
    fn owner_only_paths(&self, kind: u8) -> Vec<PathBuf> {
        let mut paths = vec![self.key_file_path()];
        if kind != KIND_NONE {
            paths.push(self.locator_path(kind));
        }
        paths
    }
}
