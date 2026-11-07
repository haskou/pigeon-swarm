// SPDX-License-Identifier: AGPL-3.0-only
//! `change_kind` takes the profile lock: a call without one does not compile
//! (cards PS-842 and PS-862, SL-PS842H; the source argument of card PS-843 is
//! given, so the lock is the one argument missing).
use pigeon_crypto::local_protection::{UnlockedKind, WrappedRootKey};
use pigeon_platform::keystore::FactorSource;
use pigeon_platform::profile_lock::ProfileLock;
use pigeon_store::key_files::{KeyFiles, Locator};

fn probe(
    files: &KeyFiles<'_>,
    root_key: &WrappedRootKey,
    locator: &Locator,
    source: &dyn FactorSource,
) {
    let _ = files.change_kind(root_key, Some(locator), source);
}

fn main() {}
