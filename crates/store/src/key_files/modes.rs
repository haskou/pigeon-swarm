// SPDX-License-Identifier: AGPL-3.0-only
//! The mode of the key files, of the attempt list and of the database (ADR 0008
//! section 2.10): a file whose mode bits are wider than owner-only is reported
//! and set back, never refused. Anything else the check finds is its error, which the unlock
//! refuses: a volume that keeps no owner, and on macOS an access control list
//! with an "allow" entry (a profile copied or restored with an entry on its
//! database is caught here; the key file and the locator are refused at their
//! read already, `pigeon_platform::key_files::read_bounded`). Setting back
//! removes the entries too.

use std::fmt;
use std::io;
use std::path::PathBuf;

use pigeon_crypto::local_protection::factor_kind_has_locator;
use pigeon_platform::key_files::SiblingFile;

use super::KeyFiles;
use crate::error::StoreError;

/// A key file named in the report of [`KeyFiles::owner_only_modes`], for the
/// warning a caller logs. It is shown, never handed out as a path: no accessor,
/// `AsRef<Path>` or `Deref`, so the report gives no module the raw path of a live
/// locator to remove without the profile lock. `Display` shows the path.
#[derive(Debug)]
pub struct ReportedKeyFile(PathBuf);

impl fmt::Display for ReportedKeyFile {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.display().fmt(formatter)
    }
}

impl KeyFiles<'_> {
    /// The files of `kind` (the key file, then the locator of `kind`, if the
    /// kind has one, then the database, its journal and the attempt list), each with
    /// whether its mode bits are
    /// owner-only at this moment (`false`: wide bits, reported and set back).
    /// Each file is a [`ReportedKeyFile`], to show and not to act on.
    ///
    /// A file that cannot be judged, or that the platform refuses (a volume
    /// that keeps no owner, an access control entry that may grant access), is
    /// the error of that path alone, and the other paths are still checked;
    /// the caller refuses the unlock on it (ADR 0008 section 2.10).
    ///
    /// A file that is not there is left out: nobody can read it, and the read
    /// or the open that follows answers for it (a database that was moved away
    /// is `StoreError::StorageMissingOrPresent` there).
    #[must_use]
    pub fn owner_only_modes(&self, kind: u8) -> Vec<(ReportedKeyFile, Result<bool, StoreError>)> {
        self.owner_only_paths(kind)
            .into_iter()
            .filter_map(|path| match self.files.is_owner_only(&path) {
                Err(error) if error.kind() == io::ErrorKind::NotFound => None,
                owner_only => Some((ReportedKeyFile(path), owner_only.map_err(StoreError::from))),
            })
            .collect()
    }

    /// Sets the key file, the locator of `kind`, the database, its journal and
    /// the attempt list back to owner-only (0600 on unix, and no access control entry on macOS; an
    /// `Unsupported` error elsewhere). Called only after a successful unlock under
    /// that kind (ADR 0008 section 2.10); a failure changes no content.
    ///
    /// Every path is attempted even when one fails, so a key file whose mode
    /// cannot be changed does not leave the locator of its kind wide; the
    /// first error is returned after the last attempt, and the unlock fails on
    /// it. A file that is not there is no error (nothing to set back).
    ///
    /// # Errors
    ///
    /// [`StoreError::Io`] when a mode cannot be changed.
    pub fn restrict_to_owner(&self, kind: u8) -> Result<(), StoreError> {
        let mut first_error = None;
        for path in self.owner_only_paths(kind) {
            match self.files.restrict_to_owner(&path) {
                Ok(()) => {}
                // Not there: nothing to set back, as in `owner_only_modes`.
                Err(error) if error.kind() == io::ErrorKind::NotFound => {}
                Err(error) => {
                    first_error.get_or_insert_with(|| StoreError::from(error));
                }
            }
        }
        match first_error {
            Some(error) => Err(error),
            None => Ok(()),
        }
    }

    /// The files this profile keeps owner-only: `<db>.rootkey`, for a kind
    /// that has one its locator, the database itself (its pages are
    /// encrypted, but no other user is to read them either), its rollback
    /// journal when one is there (a crash in a transaction leaves it, and it
    /// holds pages of the database), and the attempt list `<db>.t1-attempts`,
    /// whatever the kind (a kind change leaves it): its read at the clean-up
    /// after the unlock only logs a refusal, so it is judged here, before the
    /// password is derived, and set back with the others.
    fn owner_only_paths(&self, kind: u8) -> Vec<PathBuf> {
        let mut paths = vec![self.key_file_path()];
        if factor_kind_has_locator(kind) {
            paths.push(self.locator_path(kind));
        }
        paths.push(self.database.clone());
        paths.push(self.sibling(SiblingFile::Journal));
        paths.push(self.sibling(SiblingFile::AttemptList));
        paths
    }
}
