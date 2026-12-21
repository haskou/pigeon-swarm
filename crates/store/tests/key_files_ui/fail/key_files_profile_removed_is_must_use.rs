// SPDX-License-Identifier: AGPL-3.0-only
//! `remove_profile` answers a `#[must_use]` `ProfileRemoved`: an outcome
//! dropped unread does not compile under `deny(unused_must_use)`.
#![deny(unused_must_use)]
use pigeon_key_protection_charter::KeyProtectionCharter;
use pigeon_platform::keystore::os_keychain_source;
use pigeon_platform::profile_lock::ProfileLock;
use pigeon_store::{error::StoreError, key_files::KeyFiles};

fn probe(
    files: &KeyFiles<'_>,
    lock: &mut ProfileLock,
    charter: &KeyProtectionCharter,
) -> Result<(), StoreError> {
    files.remove_profile(lock, &os_keychain_source(charter))?;
    Ok(())
}

fn main() {
    let _ = probe;
}
