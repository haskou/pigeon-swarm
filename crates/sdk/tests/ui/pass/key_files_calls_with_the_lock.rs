// SPDX-License-Identifier: AGPL-3.0-only
//! Negative control for the `key_files_*` and `reported_key_file_*` fail
//! probes: the same imports compile, and the permitted shapes are accepted (the
//! rewrites given the lock one after the other, and the reported file shown),
//! so the failures cannot be the harness (cards PS-842 and PS-862).
use pigeon_crypto::local_protection::{UnlockedKind, WrappedRootKey};
use pigeon_platform::profile_lock::ProfileLock;
use pigeon_store::key_files::{KeyFiles, Locator};

fn probe(
    files: &KeyFiles<'_>,
    lock: &mut ProfileLock,
    token: UnlockedKind,
    root_key: &WrappedRootKey,
    locator: &Locator,
) -> String {
    let _ = files.remove_other_locators(lock, token);
    let _ = files.change_kind(lock, root_key, Some(locator));
    files
        .owner_only_modes(0x01)
        .into_iter()
        .map(|(reported, _owner_only)| reported.to_string())
        .collect()
}

fn main() {}
