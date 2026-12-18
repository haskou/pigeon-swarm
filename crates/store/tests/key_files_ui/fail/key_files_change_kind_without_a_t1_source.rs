// SPDX-License-Identifier: AGPL-3.0-only
//! `change_kind` takes the `os-keychain`
//! source it removes the old T1 item with:
//! a call without one does not compile.
//! The charter is given as the last argument, so the one thing missing is the
//! source (rustc then reads the charter in its place and names both).
use pigeon_crypto::local_protection::WrappedRootKey;
use pigeon_key_protection_charter::KeyProtectionCharter;
use pigeon_platform::profile_lock::ProfileLock;
use pigeon_store::key_files::{KeyFiles, Locator};

fn probe(
    files: &KeyFiles<'_>,
    lock: &mut ProfileLock,
    root_key: &WrappedRootKey,
    locator: &Locator,
    charter: &KeyProtectionCharter,
) {
    let _ = files.change_kind(lock, root_key, Some(locator), charter);
}

fn main() {}
