// SPDX-License-Identifier: AGPL-3.0-only
//! The method taken as a value and called without a lock does not compile: the
//! lock is part of its type, however it is named (cards PS-842 and PS-862).
use pigeon_crypto::local_protection::{UnlockedKind, WrappedRootKey};
use pigeon_platform::profile_lock::ProfileLock;
use pigeon_store::key_files::{KeyFiles, Locator};

fn probe(files: &KeyFiles<'_>, token: UnlockedKind) {
    let call = KeyFiles::remove_other_locators;
    let _ = call(files, token);
}

fn main() {}
