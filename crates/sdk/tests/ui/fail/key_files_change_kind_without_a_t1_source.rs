// SPDX-License-Identifier: AGPL-3.0-only
//! `change_kind` takes the `os-keychain` source it removes the old T1 item with:
//! a call without one does not compile (card PS-843, holder SL-HOLD-PS843-r2 2/6
//! W5).
use pigeon_crypto::local_protection::WrappedRootKey;
use pigeon_platform::profile_lock::ProfileLock;
use pigeon_store::key_files::{KeyFiles, Locator};

fn probe(
    files: &KeyFiles<'_>,
    lock: &mut ProfileLock,
    root_key: &WrappedRootKey,
    locator: &Locator,
) {
    let _ = files.change_kind(lock, root_key, Some(locator));
}

fn main() {}
