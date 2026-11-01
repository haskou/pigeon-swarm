// SPDX-License-Identifier: AGPL-3.0-only
//! The lock cannot be released while a rewrite still holds it: moving or
//! dropping the `ProfileLock` while a `&mut` of it is in use does not compile
//! (cards PS-842 and PS-862).
use pigeon_crypto::local_protection::{UnlockedKind, WrappedRootKey};
use pigeon_platform::profile_lock::ProfileLock;
use pigeon_store::key_files::{KeyFiles, Locator};

fn probe(files: &KeyFiles<'_>, mut lock: ProfileLock, token: UnlockedKind) {
    let lent = &mut lock;
    drop(lock);
    let _ = files.remove_other_locators(lent, token);
}

fn main() {}
