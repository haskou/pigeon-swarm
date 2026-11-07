// SPDX-License-Identifier: AGPL-3.0-only
//! `remove_profile` takes the `os-keychain` source it removes the T1 item with:
//! a call without one does not compile, as a method or as a value (card PS-963).
use pigeon_platform::profile_lock::ProfileLock;
use pigeon_store::key_files::KeyFiles;

fn probe(files: &KeyFiles<'_>, lock: &mut ProfileLock) {
    let _ = files.remove_profile(lock);
}

fn as_a_value(files: &KeyFiles<'_>, lock: &mut ProfileLock) {
    let remove = KeyFiles::remove_profile;
    let _ = remove(files, lock);
}

fn main() {}
