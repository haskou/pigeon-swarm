// SPDX-License-Identifier: AGPL-3.0-only
//! The default profile folder of the user: the place of the profile for a
//! client that is started without a folder (ADR 0004 section 2, `default_dir`).
//!
//! | System | Folder | Base |
//! |---|---|---|
//! | Linux | `<base>/pigeon-swarm` | `XDG_DATA_HOME` when set and not empty, else `.local/share` of the home |
//! | macOS | `<base>/Pigeon Swarm` | `Library/Application Support` of the home that the user database names; no variable is read |
//!
//! This module says where the folder is and makes only `.local` and
//! `.local/share`. [`crate::data_dir::prepare_held`] makes, locks and judges the
//! folder itself, so every refusal of a place that another user can reach is there.
//! The parents are made before that judgement: under a home that it then
//! refuses, these two empty folders can stay, with nothing of the profile in
//! them.

use std::path::PathBuf;

#[cfg(any(target_os = "linux", target_os = "macos"))]
mod place;
#[cfg(test)]
mod tests;

/// Why there is no default profile folder. Holds paths and an error number,
/// never a text of the operating system.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum DefaultDirError {
    /// The system names no home folder for the user.
    #[error("the default profile folder: the system names no home folder for this user")]
    NoHome,
    /// `XDG_DATA_HOME` or the home folder is not a full path. It is refused,
    /// not ignored: ignoring it would open a folder the user did not mean.
    #[error("the default profile folder: its base {} is not a full path (on Linux it is XDG_DATA_HOME or HOME)", .base.display())]
    RelativeBase {
        /// The value as it was given.
        base: PathBuf,
    },
    /// The base is missing, is no folder or cannot be reached. It is not made:
    /// it may be on a disk that is not mounted.
    #[error("the default profile folder: its base {} is missing, is not a folder or cannot be reached; it is not made, since its disk may not be mounted", .base.display())]
    BaseUnavailable {
        /// The folder that must exist.
        base: PathBuf,
    },
    /// A folder between the home and the profile folder could not be made.
    #[error("the default profile folder: cannot make its parent {} (error number {})", .parent.display(), .os_error.map_or_else(|| "unknown".to_owned(), |number| number.to_string()))]
    ParentNotMade {
        /// The folder that could not be made.
        parent: PathBuf,
        /// The error number of the operating system, when it gave one.
        os_error: Option<i32>,
    },
    /// This target has no default profile folder.
    #[error("the default profile folder: not supported on this platform")]
    Unsupported,
}

/// The default profile folder of the user, with its parents made. The folder
/// itself may be missing and is not judged: hand it to
/// [`crate::data_dir::prepare_held`] before the profile is opened in it.
///
/// # Errors
///
/// [`DefaultDirError`]: no home, a base that is not a full path or not there,
/// a parent that cannot be made, or a target other than Linux and macOS.
pub fn default_profile_dir() -> Result<PathBuf, DefaultDirError> {
    #[cfg(target_os = "linux")]
    {
        place::on_linux(std::env::var_os("XDG_DATA_HOME"), std::env::home_dir())?
            .with_parents_made()
    }
    #[cfg(target_os = "macos")]
    {
        place::on_macos(pigeon_macos::user::home_of_effective_user().ok())?.with_parents_made()
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    {
        Err(DefaultDirError::Unsupported)
    }
}
