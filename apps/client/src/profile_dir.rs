// SPDX-License-Identifier: AGPL-3.0-only
//! The profile folder of one instance: made for its owner only, judged and
//! locked before the profile is opened in it (`docs/security/desktop-client.md`
//! section 2.5, rules 22 and 23).
//!
//! [`crate::start_folder::open`] calls [`prepare`] once, before the backends
//! and the window. The judgement, its order and the two locks are those of
//! `pigeon-platform` ([`pigeon_platform::data_dir::prepare_held`]): a folder
//! that others can reach and an entry of a foreign user or with a second name
//! are refused, never repaired. The one thing it clears is what a stopped
//! first setup left, a temporary that is the key file itself. The client holds
//! no platform `cfg` and no file call: it keeps the folder the platform
//! resolved. The cases live with the platform; this module only wires it.

use std::path::{Path, PathBuf};

use pigeon_platform::data_dir::{self, DataDirError, HeldFolderError};
use pigeon_platform::profile_lock::{LockError, ProfileLock};
use pigeon_platform::target_gate::{self, TargetRefused};
use thiserror::Error;

use crate::backend::sdk_first_run::PROFILE_DATABASE_FILE;

/// The name the lock of a running client is taken for. The platform adds
/// `.lock` to it: the file is `client.lock`, it stays empty and is never
/// deleted (ADR 0008 section 2.10).
const LOCKED_NAME: &str = "client";

/// Why the profile folder was refused. The start ends on it before the profile,
/// a backend or the window of the app is opened.
#[derive(Debug, Error)]
pub enum ProfileDirError {
    /// The platform refused the folder. The cause names the folder as it was
    /// typed and what to change.
    #[error("the profile folder was refused")]
    Folder(#[source] DataDirError),
    /// This build may open profiles, but the platform has no judgement of a
    /// folder for its target, so no profile is opened in an unjudged folder.
    #[error("the profile folder cannot be judged on this platform")]
    Unjudged(#[source] DataDirError),
}

/// Why [`prepare`] gave no folder.
#[derive(Debug)]
pub enum NotPrepared {
    /// The folder was refused.
    Refused(ProfileDirError),
    /// The lock of the client could not be taken in the folder.
    NotLocked {
        /// The folder: as the platform resolved it, or as typed on a target
        /// that opens no profile.
        folder: PathBuf,
        /// Why there is no lock.
        cause: LockError,
    },
}

/// Makes the folder `typed` for its owner only when it is missing, judges it
/// and takes the lock of the client in it. Gives the folder the platform
/// resolved, and the lock.
///
/// The platform judges no folder off unix and answers `Unsupported`. On a
/// target that `target_gate` refuses, that is the refusal of the target; on a
/// target the gate admits, it is a refusal of its own, so no profile opens in
/// an unjudged folder.
///
/// # Errors
///
/// [`NotPrepared::Refused`] with [`ProfileDirError::Folder`] when the platform
/// refused the folder and with [`ProfileDirError::Unjudged`] when it cannot
/// judge it; [`NotPrepared::NotLocked`] when the lock of the client is held,
/// cannot be used, or is refused with the target.
pub fn prepare(typed: &Path) -> Result<(PathBuf, ProfileLock), NotPrepared> {
    match data_dir::prepare_held(typed, LOCKED_NAME, PROFILE_DATABASE_FILE) {
        Ok((folder, lock)) => Ok((folder.path().to_owned(), lock)),
        Err(refusal) => {
            let target_refused = target_gate::clear_this_build().err();
            Err(not_prepared(typed, refusal, target_refused))
        }
    }
}

/// The answer to `refusal`, on a target that is refused (`target_refused`) or
/// not.
fn not_prepared(
    typed: &Path,
    refusal: HeldFolderError,
    target_refused: Option<TargetRefused>,
) -> NotPrepared {
    match (refusal, target_refused) {
        (HeldFolderError::Lock { folder, cause }, _) => NotPrepared::NotLocked { folder, cause },
        (HeldFolderError::Folder(DataDirError::Unsupported { .. }), Some(refused)) => {
            NotPrepared::NotLocked {
                folder: typed.to_owned(),
                cause: LockError::TargetRefused(refused),
            }
        }
        (HeldFolderError::Folder(unsupported @ DataDirError::Unsupported { .. }), None) => {
            NotPrepared::Refused(ProfileDirError::Unjudged(unsupported))
        }
        (HeldFolderError::Folder(refused), _) => {
            NotPrepared::Refused(ProfileDirError::Folder(refused))
        }
    }
}

#[cfg(test)]
mod tests;
