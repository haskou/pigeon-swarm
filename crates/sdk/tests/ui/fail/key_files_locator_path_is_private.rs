// SPDX-License-Identifier: AGPL-3.0-only
//! `KeyFiles::locator_path` is private to the store: no caller outside it can
//! name a locator file to act on (card PS-862, SL-PS842H; kills mutant m5).
use pigeon_crypto::local_protection::{UnlockedKind, WrappedRootKey};
use pigeon_platform::profile_lock::ProfileLock;
use pigeon_store::key_files::{KeyFiles, Locator};

fn probe(files: &KeyFiles<'_>) {
    let _ = files.locator_path(0x01);
}

fn main() {}
