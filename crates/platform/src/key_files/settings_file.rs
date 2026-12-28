// SPDX-License-Identifier: AGPL-3.0-only
//! The settings file of the desktop client: `settings.toml` in the profile
//! folder, read and rewritten only here. The client names no file call.
//!
//! The folder is judged first, also when the file is absent (the checks of
//! [`crate::data_dir::check`]); the file is then opened without following a
//! link and judged on the open descriptor: regular, the user's own, no group
//! or other bit, one name, and on macOS no extended ACL allow entry. A refused file is never repaired and never
//! replaced. The read takes at most [`SETTINGS_FILE_MAX_LEN`] bytes and one
//! more to see a longer file, which it refuses; a write is the
//! atomic replace of the other key files (a synced temporary, a rename, a
//! directory sync). Unix, so Linux and macOS; every other target answers
//! [`SettingsFileError::Unsupported`] before any file call. The file holds no
//! secret, so no lock binds a write (`docs/security/desktop-client.md`
//! section 2.4, rules 18 to 21).

use std::io;
use std::path::{Path, PathBuf};

use super::{replace, write_unique_temporary};
use crate::AclRefusal;
use crate::data_dir::{self, DataDirError};

/// The name of the settings file inside the profile folder.
pub const SETTINGS_FILE_NAME: &str = "settings.toml";

/// The most bytes the settings file may have, read or written.
pub const SETTINGS_FILE_MAX_LEN: usize = 16 * 1024;

/// Why the settings file could not be read. No variant holds a byte of the
/// file.
#[derive(Debug, thiserror::Error)]
pub enum SettingsFileError {
    /// The profile folder was refused (a link, not the user's, open to
    /// others, an entry of a foreign user or with a second name).
    #[error("the profile folder of the settings file was refused")]
    Folder(#[source] DataDirError),
    /// The file is a symbolic link, also a dangling one.
    #[error("the settings file is a symbolic link; remove the link")]
    Link,
    /// The file is not a regular file.
    #[error("the settings file is not a regular file")]
    NotRegular,
    /// The file belongs to another user.
    #[error("the settings file is owned by uid {owner}, not by the user (uid {user})")]
    NotOwned {
        /// The owner of the file.
        owner: u32,
        /// The user of this process.
        user: u32,
    },
    /// The group or others have a permission bit on the file.
    #[error("the settings file has mode {mode:04o}: run chmod 600 on it")]
    OpenToOthers {
        /// The permission bits of the file.
        mode: u32,
    },
    /// The file has more than one name.
    #[error("the settings file has {links} hard links")]
    HardLinked {
        /// The number of names of the file.
        links: u64,
    },
    /// On macOS: the extended ACL of the file grants access whatever its mode
    /// says, or cannot be read.
    #[error("{}", .reason.refusal_of("the settings file"))]
    ExtendedAcl {
        /// Why it was refused.
        reason: AclRefusal,
    },
    /// The file is longer than [`SETTINGS_FILE_MAX_LEN`].
    #[error("the settings file is longer than {SETTINGS_FILE_MAX_LEN} bytes")]
    TooLarge,
    /// The file could not be opened, for a reason other than "does not exist".
    #[error("the settings file cannot be opened")]
    Open(#[source] io::Error),
    /// The file could not be read.
    #[error("the settings file cannot be read")]
    Read(#[source] io::Error),
    /// This target has no settings file reader.
    #[error("the settings file {} is read only on Linux and macOS", .path.display())]
    Unsupported {
        /// The file.
        path: PathBuf,
    },
}

/// Why the settings file could not be updated.
#[derive(Debug, thiserror::Error)]
pub enum SettingsUpdateError<E> {
    /// The current file or its folder was refused; nothing was composed.
    #[error("the current settings file was refused")]
    File(#[source] SettingsFileError),
    /// The caller refused to compose the new bytes. `E` is the caller's own
    /// fault type, so it is carried as it is.
    #[error("the new settings were refused")]
    Compose(E),
    /// The new bytes are longer than [`SETTINGS_FILE_MAX_LEN`]; nothing was
    /// created.
    #[error("the new settings are longer than {SETTINGS_FILE_MAX_LEN} bytes")]
    TooLarge,
    /// The new file could not be written; the old file is unchanged.
    #[error("the settings file cannot be written")]
    Write(#[source] io::Error),
}

/// Reads the settings file of the profile folder `profile_dir`: `None` when
/// the file is not there (`ENOENT`) or the folder is not there, the bytes
/// otherwise.
///
/// # Errors
///
/// [`SettingsFileError`]: the folder or the file is refused, the file is
/// longer than [`SETTINGS_FILE_MAX_LEN`], or any open or read failure but
/// `ENOENT`; [`SettingsFileError::Unsupported`] off unix.
pub fn read_settings_file(profile_dir: &Path) -> Result<Option<Vec<u8>>, SettingsFileError> {
    match judged_file_path(profile_dir) {
        Ok(path) => read_file(&path),
        Err(SettingsFileError::Folder(DataDirError::Missing { .. })) => Ok(None),
        Err(error) => Err(error),
    }
}

/// Replaces the settings file of `profile_dir` with the bytes that `compose`
/// makes of the current ones (`None` when there is no file).
///
/// The folder and the current file are judged first; a refusal ends the call
/// before `compose` runs and writes nothing. `compose` runs once. The new
/// bytes are checked against [`SETTINGS_FILE_MAX_LEN`] before any temporary is
/// created.
///
/// # Errors
///
/// [`SettingsUpdateError`].
pub fn update_settings_file<E>(
    profile_dir: &Path,
    compose: impl FnOnce(Option<&[u8]>) -> Result<Vec<u8>, E>,
) -> Result<(), SettingsUpdateError<E>> {
    let path = judged_file_path(profile_dir).map_err(SettingsUpdateError::File)?;
    let current = read_file(&path).map_err(SettingsUpdateError::File)?;
    let bytes = compose(current.as_deref()).map_err(SettingsUpdateError::Compose)?;
    if bytes.len() > SETTINGS_FILE_MAX_LEN {
        return Err(SettingsUpdateError::TooLarge);
    }
    let temporary = write_unique_temporary(&path, &bytes).map_err(SettingsUpdateError::Write)?;
    replace(temporary, &path).map_err(SettingsUpdateError::Write)
}

/// The path of the settings file below the judged, resolved profile folder.
/// The one place that judges the folder and names the file.
fn judged_file_path(profile_dir: &Path) -> Result<PathBuf, SettingsFileError> {
    match data_dir::check(profile_dir) {
        Ok(folder) => Ok(folder.path().join(SETTINGS_FILE_NAME)),
        Err(DataDirError::Unsupported { path }) => Err(SettingsFileError::Unsupported { path }),
        Err(error) => Err(SettingsFileError::Folder(error)),
    }
}

/// The read of the file at `path` as the user of this process.
fn read_file(path: &Path) -> Result<Option<Vec<u8>>, SettingsFileError> {
    #[cfg(unix)]
    {
        read_as(path, crate::place_check::effective_user())
    }
    #[cfg(not(unix))]
    {
        Err(SettingsFileError::Unsupported {
            path: path.to_owned(),
        })
    }
}

/// The read of [`read_settings_file`] on a path; `user` is a parameter so the
/// tests reach the owner half of the rule as a user that is not root.
#[cfg(unix)]
fn read_as(path: &Path, user: u32) -> Result<Option<Vec<u8>>, SettingsFileError> {
    use super::descriptor::{OpenFailure, classify_open_error, judge_opened};
    use pigeon_fsio::key_file::open_no_follow;

    let mut opened = match open_no_follow(path) {
        Ok(opened) => opened,
        Err(error) => {
            return match classify_open_error(&error) {
                OpenFailure::Missing => Ok(None),
                OpenFailure::Link => Err(SettingsFileError::Link),
                OpenFailure::Other => Err(SettingsFileError::Open(error)),
            };
        }
    };
    let facts = opened.facts().map_err(SettingsFileError::Read)?;
    judge_opened(&opened, &facts, user).map_err(|refusal| refused(&refusal, user))?;
    read_capped(&mut opened).map(Some)
}

/// Reads at most the limit from the open file and probes one byte more: the
/// read never takes more than the limit plus that byte, whatever the length of
/// the file, and one more byte means the file is too long.
#[cfg(unix)]
fn read_capped(
    opened: &mut pigeon_fsio::key_file::OpenedKeyFile,
) -> Result<Vec<u8>, SettingsFileError> {
    let bytes = opened
        .read_at_most(SETTINGS_FILE_MAX_LEN)
        .map_err(SettingsFileError::Read)?;
    if opened.read_one_more().map_err(SettingsFileError::Read)? {
        return Err(SettingsFileError::TooLarge);
    }
    Ok(bytes)
}

/// The error of a refusal of the descriptor judge.
#[cfg(unix)]
fn refused(refusal: &super::descriptor::DescriptorRefusal, user: u32) -> SettingsFileError {
    use super::descriptor::DescriptorRefusal;
    match refusal {
        DescriptorRefusal::NotRegular => SettingsFileError::NotRegular,
        DescriptorRefusal::NotOwned { owner } => SettingsFileError::NotOwned {
            owner: *owner,
            user,
        },
        DescriptorRefusal::OpenToOthers { mode } => SettingsFileError::OpenToOthers { mode: *mode },
        DescriptorRefusal::HardLinked { links } => SettingsFileError::HardLinked { links: *links },
        #[cfg(target_os = "macos")]
        DescriptorRefusal::ExtendedAcl(reason) => {
            SettingsFileError::ExtendedAcl { reason: *reason }
        }
    }
}

#[cfg(test)]
mod tests;
