// SPDX-License-Identifier: AGPL-3.0-only
//! Removing a profile that a recovery made and then could not use, when the node
//! never stored a `DeviceList` that names it.

use pigeon_store::key_files::{FileSystem, PlatformFiles};

use crate::profile::Profile;

/// Closes `profile` and removes everything it made: the database, its `SQLite`
/// sidecars, the key file and every locator, under the profile lock it holds,
/// released only after the last removal (`Profile::remove_files`, card
/// PS-865: no other process can open or create the profile in between).
///
/// Only for a profile that no record from it ever reached a node: the keys in
/// it signed nothing that was published, so removing it strands nothing. A
/// failure to remove a file is logged and not returned, because the error the
/// caller reports is the one that ended the recovery; the leftover makes the
/// next recovery on this path fail with `AlreadyExists` instead of reuse it.
pub(super) fn discard_new_profile(profile: Profile) {
    discard_through(profile, &PlatformFiles);
}

/// As [`discard_new_profile`], through `files`, the store's file-system port,
/// so a test can watch the removals.
pub(crate) fn discard_through(profile: Profile, files: &dyn FileSystem) {
    if let Err(error) = profile.remove_files(files) {
        tracing::warn!(
            %error,
            "a file of a profile that was discarded could not be removed"
        );
    }
}
