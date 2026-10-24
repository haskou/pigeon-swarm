// SPDX-License-Identifier: AGPL-3.0-only
//! The merge rules over the keyed entries (module documentation of
//! `device_list`): a per-key join, and the revocations-only fallback.

use std::collections::BTreeMap;

use super::entry::{Entry, KeyBytes};

impl Entry {
    /// The join of two entries of one key (module documentation).
    fn join(self, other: Self) -> Self {
        Self {
            key: self.key,
            device_id: self.device_id.min(other.device_id),
            revoked: self.revoked || other.revoked,
        }
    }
}

/// The join of two sets of entries, without the cap.
pub(super) fn join(
    ours: &BTreeMap<KeyBytes, Entry>,
    theirs: &BTreeMap<KeyBytes, Entry>,
) -> BTreeMap<KeyBytes, Entry> {
    let mut merged = ours.clone();
    for (key_bytes, entry) in theirs {
        merged
            .entry(*key_bytes)
            .and_modify(|current| *current = current.join(*entry))
            .or_insert(*entry);
    }
    merged
}

/// `ours` with every key that `theirs` revokes revoked too, and nothing
/// added: the fallback of a contact whose join would pass the cap
/// (`VerifiedDeviceList::verify`). A revocation is never lost; an addition
/// the contact cannot hold is not trusted.
pub(super) fn with_revocations_of(
    ours: &BTreeMap<KeyBytes, Entry>,
    theirs: &BTreeMap<KeyBytes, Entry>,
) -> BTreeMap<KeyBytes, Entry> {
    let mut updated = ours.clone();
    for (key_bytes, entry) in &mut updated {
        if theirs.get(key_bytes).is_some_and(|other| other.revoked) {
            entry.revoked = true;
        }
    }
    updated
}
