// SPDX-License-Identifier: AGPL-3.0-only
//! `KeyFiles::change_kind` takes the key protection charter as its last argument (ADR 0004 section
//! 13.3): a call without it does not compile (E0061), so only a crate that can name
//! `pigeon-key-protection-charter` changes the key files this way (control:
//! `pass/key_protection_charter_twins.rs`).
use pigeon_crypto::local_protection::WrappedRootKey;
use pigeon_platform::keystore::FactorSource;
use pigeon_platform::profile_lock::ProfileLock;
use pigeon_store::key_files::{KeyFiles, Locator};

fn without_charter(
    files: &KeyFiles<'_>,
    lock: &mut ProfileLock,
    root_key: &WrappedRootKey,
    new_locator: Option<&Locator>,
    source: &dyn FactorSource,
) {
    let _ = files.change_kind(lock, root_key, new_locator, source);
}

fn main() {
    let _ = without_charter;
}
