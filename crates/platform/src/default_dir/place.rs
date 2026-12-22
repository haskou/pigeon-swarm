// SPDX-License-Identifier: AGPL-3.0-only
//! The rule behind [`super::default_profile_dir`]: [`on_linux`] and
//! [`on_macos`] are pure functions over the variables and the home, and
//! [`Place::with_parents_made`] is the one step that touches the disk.

#[cfg(any(test, target_os = "linux"))]
use std::ffi::OsString;
use std::path::{Path, PathBuf};

use pigeon_fsio::data_dir::{create_private_dir, restrict_created_dir};

use super::DefaultDirError;

#[cfg(test)]
mod tests;

/// The profile folder below the base, on Linux.
#[cfg(any(test, target_os = "linux"))]
const LINUX_FOLDER: &str = "pigeon-swarm";
/// The folders from the home down to the base, on Linux without
/// `XDG_DATA_HOME`.
#[cfg(any(test, target_os = "linux"))]
const LINUX_PARENTS: &[&str] = &[".local", "share"];
/// The profile folder below the base, on macOS.
#[cfg(any(test, target_os = "macos"))]
const MACOS_FOLDER: &str = "Pigeon Swarm";
/// The base below the home, on macOS, which makes it in every home.
#[cfg(any(test, target_os = "macos"))]
const MACOS_BASE: &str = "Library/Application Support";

/// Where the default folder is, before anything on the disk was looked at.
#[derive(Debug, PartialEq, Eq)]
pub(super) struct Place {
    /// A full path that must exist; it is never made.
    base: PathBuf,
    /// The folders below `base` that are made when they are missing, in order.
    parents: &'static [&'static str],
    /// The profile folder below them.
    folder: &'static str,
}

/// The place on Linux for this value of `XDG_DATA_HOME` and this home. An
/// empty value counts as not set.
#[cfg(any(test, target_os = "linux"))]
pub(super) fn on_linux(
    data_home: Option<OsString>,
    home: Option<PathBuf>,
) -> Result<Place, DefaultDirError> {
    let data_home = data_home.filter(|value| !value.is_empty());
    let (base, parents) = match data_home {
        Some(data_home) => (full_path(PathBuf::from(data_home))?, &[] as &[&str]),
        None => (full_home(home)?, LINUX_PARENTS),
    };
    Ok(Place {
        base,
        parents,
        folder: LINUX_FOLDER,
    })
}

/// The place on macOS for this home. No variable is a parameter: a start from
/// the Finder and one from a terminal open the same folder.
#[cfg(any(test, target_os = "macos"))]
pub(super) fn on_macos(home: Option<PathBuf>) -> Result<Place, DefaultDirError> {
    Ok(Place {
        base: full_home(home)?.join(MACOS_BASE),
        parents: &[],
        folder: MACOS_FOLDER,
    })
}

fn full_home(home: Option<PathBuf>) -> Result<PathBuf, DefaultDirError> {
    home.filter(|home| !home.as_os_str().is_empty())
        .ok_or(DefaultDirError::NoHome)
        .and_then(full_path)
}

fn full_path(base: PathBuf) -> Result<PathBuf, DefaultDirError> {
    if base.is_absolute() {
        Ok(base)
    } else {
        Err(DefaultDirError::RelativeBase { base })
    }
}

impl Place {
    /// The profile folder, after its missing parents were made with mode
    /// `0700`. A parent that exists is left as it is: `data_dir` judges it.
    pub(super) fn with_parents_made(self) -> Result<PathBuf, DefaultDirError> {
        if !self.base.is_dir() {
            return Err(DefaultDirError::BaseUnavailable { base: self.base });
        }
        let mut folder = self.base;
        for parent in self.parents {
            folder.push(parent);
            make_parent(&folder)?;
        }
        folder.push(self.folder);
        Ok(folder)
    }
}

fn make_parent(parent: &Path) -> Result<(), DefaultDirError> {
    create_private_dir(parent)
        // A `umask` may have narrowed the mode of the create.
        .and_then(|created| created.map(restrict_created_dir).transpose())
        .map(drop)
        .map_err(|error| DefaultDirError::ParentNotMade {
            parent: parent.to_owned(),
            os_error: error.raw_os_error(),
        })
}
