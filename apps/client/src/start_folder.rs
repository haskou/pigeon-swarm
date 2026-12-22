// SPDX-License-Identifier: AGPL-3.0-only
//! The profile folder of a start: chosen, judged and held.
//!
//! [`choose`] takes the folder the arguments name or, when they name none, the
//! default folder of the user, and never falls back from one to the other.
//! [`open`] has the platform make and judge it ([`crate::profile_dir`]), then
//! takes the lock `client.lock` in it, so a second start on the same folder is
//! told so before any backend starts (`docs/security/desktop-client.md` rules 22 and
//! 23). That lock does not replace the lock of `profile.db`, which the account
//! library takes at each open and which the command line knows alone.

use std::path::{Path, PathBuf};

use pigeon_platform::default_dir::DefaultDirError;
use pigeon_platform::profile_lock::{LockError, ProfileLock};

use crate::profile_dir;
use crate::start_refusal::{ClientLockBroken, StartRefusal};

/// The name the lock of a running client is taken for. The platform adds
/// `.lock` to it: the file is `client.lock`, it stays empty and is never
/// deleted (ADR 0008 section 2.10).
const LOCKED_NAME: &str = "client";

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

/// Has the platform make and judge `folder`, then takes the client lock in it.
///
/// # Errors
/// [`StartRefusal::Folder`] when the folder is refused; nothing is made in it
/// then. [`StartRefusal::InUse`] when a client runs on it,
/// [`StartRefusal::LockBroken`] when its lock file cannot be used and
/// [`StartRefusal::Target`] on a target that opens no profile.
pub fn open(folder: &Path) -> Result<StartFolder, StartRefusal> {
    let path = profile_dir::prepare(folder).map_err(StartRefusal::Folder)?;
    match ProfileLock::acquire(&path.join(LOCKED_NAME)) {
        Ok(lock) => Ok(StartFolder { path, _lock: lock }),
        Err(LockError::AlreadyHeld) => Err(StartRefusal::InUse { folder: path }),
        Err(LockError::Io(source)) => Err(StartRefusal::LockBroken {
            folder: path,
            cause: ClientLockBroken(source),
        }),
        Err(LockError::TargetRefused(refused)) => Err(StartRefusal::Target(refused)),
    }
}

#[cfg(test)]
mod tests;
