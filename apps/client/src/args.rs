// SPDX-License-Identifier: AGPL-3.0-only
//! The start arguments of the client: a closed list.
//!
//! The list is empty, or it is `--profile-dir <path>`; the path starts at the
//! root of the file system and has no `..` part. An empty list is a start on
//! the default folder of the user ([`crate::start_folder::choose`]). An unknown
//! or a repeated argument, or one without its path, is a typed error, and
//! `main` ends the process on it with no window and before any call of the
//! window system. That matters on macOS: the system reads every `-Key value`
//! pair of the command line as a user default of the app, so an argument this
//! parser let through could change the window system or the webview without
//! passing any code of the client.
//!
//! [`parse`] is pure: it opens no file and reads no environment. The folder is
//! made and judged afterwards by [`crate::profile_dir::prepare`].

use std::ffi::{OsStr, OsString};
use std::fmt;
use std::path::{Component, PathBuf};

/// The one argument of the client: the folder that holds the profile, when it
/// is not the default one.
pub const PROFILE_DIR_ARGUMENT: &str = "--profile-dir";

/// What the client was started with.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StartArgs {
    /// The folder of the profile, as typed; `None` when the start names none.
    /// [`crate::profile_dir::prepare`] makes it when it is missing and judges
    /// it.
    pub profile_dir: Option<PathBuf>,
}

/// Why the start arguments were refused. No variant holds the text of an
/// argument: an unknown one is named by its position only.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ArgsError {
    /// `--profile-dir` is the last argument: no path follows it.
    MissingValue,
    /// `--profile-dir` is there more than once.
    Repeated,
    /// The path after `--profile-dir` is empty.
    EmptyPath,
    /// The path after `--profile-dir` does not start at the root. A start
    /// from the Finder has `/` as its working folder, so a relative path would
    /// name a folder nobody meant.
    RelativePath,
    /// The path after `--profile-dir` has a `..` part.
    ParentStep,
    /// An argument that is not in the list.
    Unknown {
        /// Its place on the command line, counted from 1 after the program name.
        position: usize,
    },
}

impl fmt::Display for ArgsError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::MissingValue => write!(f, "{PROFILE_DIR_ARGUMENT} needs a path after it"),
            Self::Repeated => write!(f, "{PROFILE_DIR_ARGUMENT} is given more than once"),
            Self::EmptyPath => write!(f, "the path after {PROFILE_DIR_ARGUMENT} is empty"),
            Self::RelativePath => write!(
                f,
                "the path after {PROFILE_DIR_ARGUMENT} must start at the root of the file system"
            ),
            Self::ParentStep => write!(
                f,
                "the path after {PROFILE_DIR_ARGUMENT} must not have a \"..\" part"
            ),
            Self::Unknown { position } => write!(
                f,
                "argument {position} is not known: the only argument is {PROFILE_DIR_ARGUMENT} <path>"
            ),
        }
    }
}

impl std::error::Error for ArgsError {}

/// Reads the arguments after the program name.
///
/// The first argument that breaks the list decides the error, from left to
/// right. The path is judged after the list: it must start at the root and
/// have no `..` part.
///
/// # Errors
/// [`ArgsError`] when the list is neither empty nor exactly
/// `--profile-dir <path>`.
pub fn parse(args: impl IntoIterator<Item = OsString>) -> Result<StartArgs, ArgsError> {
    let mut profile_dir: Option<PathBuf> = None;
    let mut args = args.into_iter().enumerate();
    while let Some((index, argument)) = args.next() {
        if argument.as_os_str() != OsStr::new(PROFILE_DIR_ARGUMENT) {
            return Err(ArgsError::Unknown {
                position: index + 1,
            });
        }
        if profile_dir.is_some() {
            return Err(ArgsError::Repeated);
        }
        let Some((_, path)) = args.next() else {
            return Err(ArgsError::MissingValue);
        };
        if path.as_os_str() == OsStr::new(PROFILE_DIR_ARGUMENT) {
            return Err(ArgsError::Repeated);
        }
        if path.is_empty() {
            return Err(ArgsError::EmptyPath);
        }
        profile_dir = Some(PathBuf::from(path));
    }
    if let Some(path) = &profile_dir {
        if path.components().any(|part| part == Component::ParentDir) {
            return Err(ArgsError::ParentStep);
        }
        if !path.is_absolute() {
            return Err(ArgsError::RelativePath);
        }
    }
    Ok(StartArgs { profile_dir })
}

#[cfg(test)]
mod tests;
