// SPDX-License-Identifier: AGPL-3.0-only
//! Removing a profile that a recovery made and that ends with nothing left to keep: no request that
//! carries its key left the device, or a list a node serves revokes the key.

use pigeon_key_protection::t1_store::T1Store;
use pigeon_platform::error_chain::chain_text;
use pigeon_store::key_files::{FileSystem, PlatformFiles, ProfileRemoved};

use crate::profile::Profile;

/// Closes `profile` and removes everything it made: the database, its `SQLite`
/// sidecars, the key file, every locator and its T1 item, under the profile lock
/// it holds, released only after the last removal (`Profile::remove_files`:
/// no other process can open or create the profile in
/// between).
///
/// Only for a profile whose key no node can hold as active: nothing of it was sent, or a verified
/// served list revokes the key, so removing it strands nothing. A
/// failure to remove a file, and what a removal kept, is logged by its class and
/// not returned, because the error the caller reports is the one that ended the recovery; the
/// leftover makes the next recovery on this path fail with `AlreadyExists` instead of reuse it, and
/// a kept T1 name is removed by the next clean-up at this path. The item goes from the key store of
/// the environment the profile was made in.
pub(super) fn discard_new_profile(profile: Profile) {
    let source = profile.key_store();
    discard_through(profile, &PlatformFiles, &source);
}

/// As [`discard_new_profile`], through `files`, the store's file-system port,
/// and the T1 store `source`, so a test can watch the removals and the store calls.
pub(crate) fn discard_through(profile: Profile, files: &dyn FileSystem, source: &T1Store) {
    match profile.remove_files(files, source) {
        Ok(outcome) => {
            if let Some(class) = kept_class(outcome) {
                tracing::warn!(class, "a profile that was discarded left something behind");
            }
        }
        Err(error) => tracing::warn!(
            error = %chain_text(&error),
            "a file of a profile that was discarded could not be removed"
        ),
    }
}

/// The constant class of what a discard kept, for its warning: no name, no
/// path, no byte. `None` when nothing is left.
pub(crate) const fn kept_class(outcome: ProfileRemoved) -> Option<&'static str> {
    match outcome {
        ProfileRemoved::Complete => None,
        ProfileRemoved::T1ItemKept => Some("the key store item is kept for a later clean-up"),
        ProfileRemoved::UnusableT1LocatorKept => Some("an unusable key store locator is kept"),
        ProfileRemoved::LocatorKept => Some("a locator file is kept"),
    }
}
