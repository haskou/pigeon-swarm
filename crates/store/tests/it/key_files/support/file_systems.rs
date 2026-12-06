// SPDX-License-Identifier: AGPL-3.0-only
//! The file systems that open a second reader and record the role of every removal.

use crate::file_doubles::{FileOverrides, forward_file_system};
use pigeon_platform::key_files::{KeyFileTarget, ReadError, TargetRole};
use pigeon_platform::profile_lock::{LockError, ProfileLock};
use pigeon_store::key_files::{FileSystem, PlatformFiles};
use std::cell::RefCell;
use std::io;
use std::path::{Path, PathBuf};

/// The real file system that, at every read, tries to take the lock of
/// `database` the way a second process (or a second `Profile`) would, and
/// records whether it was refused because the lock is held.
pub(crate) struct SecondOpener {
    pub(crate) database: PathBuf,
    pub(crate) refused_while_running: RefCell<Vec<bool>>,
}

impl FileOverrides for SecondOpener {
    fn read_bounded(&self, path: &Path, max_len: usize) -> Result<Vec<u8>, ReadError> {
        self.try_a_second_lock();
        PlatformFiles.read_bounded(path, max_len)
    }

    fn remove(&self, target: KeyFileTarget<'_>) -> io::Result<()> {
        self.try_a_second_lock();
        PlatformFiles.remove(target)
    }
}

forward_file_system!(SecondOpener);

impl SecondOpener {
    pub(crate) fn try_a_second_lock(&self) {
        let second = ProfileLock::acquire(&self.database);
        self.refused_while_running
            .borrow_mut()
            .push(matches!(second, Err(LockError::AlreadyHeld)));
    }
}

/// The real file system that records the role of every removal, in order, and
/// fails the removal of `fails` (a suffix, `""` for the database itself).
pub(crate) struct RecordingRemovals {
    pub(crate) fails: &'static str,
    pub(crate) removed: RefCell<Vec<String>>,
}

impl RecordingRemovals {
    pub(crate) fn failing(fails: &'static str) -> Self {
        Self {
            fails,
            removed: RefCell::new(Vec::new()),
        }
    }
}

/// The suffix a target names, `""` for the database itself.
pub(crate) fn suffix_of(target: &KeyFileTarget<'_>) -> String {
    match target.role() {
        TargetRole::Database => String::new(),
        TargetRole::Sibling(file) => file.suffix(),
    }
}

impl FileOverrides for RecordingRemovals {
    fn remove(&self, target: KeyFileTarget<'_>) -> io::Result<()> {
        let suffix = suffix_of(&target);
        let refused = suffix == self.fails;
        self.removed.borrow_mut().push(suffix);
        if refused {
            return Err(io::Error::other("refused by the test"));
        }
        PlatformFiles.remove(target)
    }
}

forward_file_system!(RecordingRemovals);
