// SPDX-License-Identifier: AGPL-3.0-only
//! `remove_other_locators` takes the profile lock: a call without one does not
//! compile (cards PS-842 and PS-862, SL-PS842H), so only the handle that holds
//! the single-open lock removes the locators of other kinds.
use pigeon_crypto::local_protection::{UnlockedKind, WrappedRootKey};
use pigeon_platform::profile_lock::ProfileLock;
use pigeon_store::key_files::{KeyFiles, Locator};

fn probe(files: &KeyFiles<'_>, token: UnlockedKind) {
    let _ = files.remove_other_locators(token);
}

fn main() {}
