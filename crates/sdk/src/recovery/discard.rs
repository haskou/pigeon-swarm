// SPDX-License-Identifier: AGPL-3.0-only
//! Removing a profile that a recovery made and then could not use, when the node
//! never stored a `DeviceList` that names it.

use std::{ffi::OsString, io, path::Path};

use pigeon_store::key_files::{KeyFiles, PlatformFiles};

use crate::profile::Profile;

/// The files `SQLite` may leave next to a database, by suffix.
const DATABASE_SIDECARS: [&str; 3] = ["-wal", "-shm", "-journal"];

/// Closes `profile` and removes everything it made at `database_path`: the
/// database, its `SQLite` sidecars and the key file (a password-only profile
/// has no locator file).
///
/// Only for a profile that no record from it ever reached a node: the keys in
/// it signed nothing that was published, so removing it strands nothing. A
/// failure to remove a file is logged and not returned, because the error the
/// caller reports is the one that ended the recovery; the leftover makes the
/// next recovery on this path fail with `AlreadyExists` instead of reuse it.
pub(super) fn discard_new_profile(profile: Profile, database_path: &Path) {
    drop(profile);
    let Ok(key_files) = KeyFiles::new(database_path, &PlatformFiles) else {
        return;
    };
    let mut leftovers = vec![database_path.to_path_buf(), key_files.key_file_path()];
    for suffix in DATABASE_SIDECARS {
        let mut name: OsString = database_path.as_os_str().to_owned();
        name.push(suffix);
        leftovers.push(name.into());
    }
    for path in leftovers {
        match std::fs::remove_file(&path) {
            Ok(()) => {}
            Err(error) if error.kind() == io::ErrorKind::NotFound => {}
            Err(error) => tracing::warn!(
                %error,
                "a file of a profile that was discarded could not be removed"
            ),
        }
    }
}
