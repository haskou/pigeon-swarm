// SPDX-License-Identifier: AGPL-3.0-only
//! `change_kind` takes the profile lock: a call without one does not compile
//! (the source argument is given, so the lock is the
//! one argument missing).
use pigeon_crypto::local_protection::{UnlockedKind, WrappedRootKey};
use pigeon_key_protection_charter::KeyProtectionCharter;
use pigeon_platform::keystore::FactorSource;
use pigeon_platform::profile_lock::ProfileLock;
use pigeon_store::key_files::{KeyFiles, Locator};

fn probe(
    files: &KeyFiles<'_>,
    root_key: &WrappedRootKey,
    locator: &Locator,
    source: &dyn FactorSource,
    charter: &KeyProtectionCharter,
) {
    let _ = files.change_kind(root_key, Some(locator), source, charter);
}

fn main() {}
