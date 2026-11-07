// SPDX-License-Identifier: AGPL-3.0-only
//! One `ProfileLock` is lent mutably to one key-file rewrite at a time: two
//! overlapping `&mut` uses of it do not compile, so a removal of locators and a
//! kind change cannot run together in one process (cards PS-842 and PS-862;
//! another handle is refused at the lock itself).
use pigeon_crypto::local_protection::{UnlockedKind, WrappedRootKey};
use pigeon_platform::keystore::FactorSource;
use pigeon_platform::profile_lock::ProfileLock;
use pigeon_store::key_files::{KeyFiles, Locator};

fn probe(
    files: &KeyFiles<'_>,
    lock: &mut ProfileLock,
    token: UnlockedKind,
    (root_key, locator): (&WrappedRootKey, &Locator),
    source: &dyn FactorSource,
) {
    let for_the_removal = &mut *lock;
    let for_the_kind_change = &mut *lock;
    let _ = files.remove_other_locators(for_the_removal, token);
    let _ = files.change_kind(for_the_kind_change, root_key, Some(locator), source);
}

fn main() {}
