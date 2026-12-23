// SPDX-License-Identifier: AGPL-3.0-only
//! The profile folder of a start: chosen, judged and held.
//!
//! [`choose`] takes the folder the arguments name or, when they name none, the
//! default folder of the user, and never falls back from one to the other.
//! [`open`] has the platform make, judge and lock it ([`crate::profile_dir`]).
//! The lock `client.lock` tells a second start on the same folder so before any
//! backend starts (`docs/security/desktop-client.md` rules 22 and 23). It does not
//! replace the lock of `profile.db`, which the account library takes at each
//! open and which the command line knows alone.

use std::path::{Path, PathBuf};

use pigeon_platform::default_dir::DefaultDirError;
use pigeon_platform::profile_lock::{LockError, ProfileLock};

use crate::profile_dir::{self, NotPrepared};
use crate::start_refusal::{ClientLockBroken, StartRefusal};

/// The judged profile folder of this start, and the lock that says a client
/// runs on it. The lock is free when this value is dropped, so `main` keeps it
/// to the end of the process.
#[derive(Debug)]
pub struct StartFolder {
    path: PathBuf,
    /// Kept only so the lock lives as long as this value.
    _lock: ProfileLock,
}

impl StartFolder {
    /// The folder as the platform resolved it. Every later open goes through
    /// this path.
    #[must_use]
    pub fn path(&self) -> &Path {
        &self.path
    }
}

/// The folder to open: `named` when the arguments name one, else the one
/// `default` gives. `default` is asked only when no folder is named.
///
/// # Errors
/// [`StartRefusal::DefaultFolder`] when no folder is named and the system gives
/// no usable place for one. No other place is tried.
pub fn choose(
    named: Option<PathBuf>,
    default: impl FnOnce() -> Result<PathBuf, DefaultDirError>,
) -> Result<PathBuf, StartRefusal> {
    named.map_or_else(|| default().map_err(StartRefusal::DefaultFolder), Ok)
}

/// Has the platform make, judge and lock `folder`.
///
/// # Errors
/// [`StartRefusal::Folder`] when the folder is refused; for an entry it holds,
/// the empty lock files can already be in it. [`StartRefusal::InUse`] when a
/// client runs on it,
/// [`StartRefusal::LockBroken`] when its lock file cannot be used and
/// [`StartRefusal::Target`] on a target that opens no profile.
pub fn open(folder: &Path) -> Result<StartFolder, StartRefusal> {
    match profile_dir::prepare(folder) {
        Ok((path, lock)) => Ok(StartFolder { path, _lock: lock }),
        Err(NotPrepared::Refused(refused)) => Err(StartRefusal::Folder(refused)),
        Err(NotPrepared::NotLocked { folder, cause }) => Err(match cause {
            LockError::AlreadyHeld => StartRefusal::InUse { folder },
            LockError::Io(source) => StartRefusal::LockBroken {
                folder,
                cause: ClientLockBroken(source),
            },
            LockError::TargetRefused(refused) => StartRefusal::Target(refused),
        }),
    }
}

#[cfg(test)]
mod tests;
