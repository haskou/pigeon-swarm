// SPDX-License-Identifier: AGPL-3.0-only
//! The data-directory lock of the commands (ADR 0031 section 5.3 rule 1): a
//! command that reads a key file or opens a node database takes the same
//! exclusive lock as the serving node, with a try that never waits, refuses
//! while it is held (a node serves or another command runs) and holds it for
//! its whole run.
//!
//! `health` (it reads the status file only), `operator-key create` (it writes
//! only outside the data directory), `network-member` and `object` (they read
//! no key file) take no lock and run beside a serving node. A command never creates the data directory: a missing one is
//! an error, so no command makes a half state that the first start would find.

use std::path::Path;

use pigeon_platform::data_dir::{DataDir, DataDirError, DataDirLock, check_locked};

/// The lock of the data directory that one command holds until it ends.
///
/// Dropping it releases the lock. No `Clone`; the directory and the lock of
/// the node key files come out only by reference.
#[must_use = "the lock is released when the value is dropped"]
pub struct CommandLock {
    directory: DataDir,
    lock: DataDirLock,
}

impl CommandLock {
    /// The data directory the lock was taken for, as the start resolves it.
    #[must_use]
    pub fn data_dir(&self) -> &DataDir {
        &self.directory
    }

    /// The lock itself, which every read and create of a node key file takes.
    pub fn lock_mut(&mut self) -> &mut DataDirLock {
        &mut self.lock
    }
}

/// Takes the exclusive lock of the data directory `path` for one command.
///
/// # Errors
///
/// [`DataDirError::Locked`] while a node or another command holds the lock,
/// [`DataDirError::Missing`] for a directory that does not exist, and every
/// other refusal of the data-directory check that the start makes.
pub fn lock_for_command(path: &Path) -> Result<CommandLock, DataDirError> {
    let (directory, lock) = check_locked(path)?;
    Ok(CommandLock { directory, lock })
}
