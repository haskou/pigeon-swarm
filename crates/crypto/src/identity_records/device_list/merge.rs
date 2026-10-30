// SPDX-License-Identifier: AGPL-3.0-only
//! The merge rules over the keyed entries (module documentation of
//! `device_list`): a per-key join, and the revocations-only fallback.

use std::collections::BTreeMap;

use pigeon_proto::identity_records::DeviceEntry;

use super::DeviceSet;
use super::entry::{Entry, KeyBytes};
use crate::error::RecordError;
use crate::identity_records::device_join::stale::{new_tombstones, with_tombstones};

impl Entry {
    /// The join of two entries of one key (module documentation).
    pub(super) fn join(self, other: Self) -> Self {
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

/// `ours` with the tombstones of `theirs` applied by the rule of the stale
/// step (`new_tombstones`, `with_tombstones`: the same code as the node's), and
/// nothing else added: the fallback of a contact whose join would pass the cap
/// (`VerifiedDeviceList::verify`). A key `ours` holds is revoked; a key it
/// lacks is added as revoked while there is room under the cap (ADR 0011
/// section 2.6 point 6.3: a revocation the contact has room for is never
/// dropped, or a later list that lists the key would make it active). An
/// addition the contact cannot hold is not trusted.
///
/// # Errors
///
/// [`RecordError::DeviceListFull`] never for maps that came from
/// `DeviceSet`; the stale step's functions are fallible.
pub(super) fn with_revocations_of(
    ours: &BTreeMap<KeyBytes, Entry>,
    theirs: &BTreeMap<KeyBytes, Entry>,
) -> Result<BTreeMap<KeyBytes, Entry>, RecordError> {
    let held = records_of(ours);
    let tombstones = new_tombstones(&held, &records_of(theirs));
    with_tombstones(&held, &tombstones)?
        .iter()
        .map(|record| {
            let entry = Entry::from_record(record)?;
            Ok((entry.key.serialize(), entry))
        })
        .collect()
}

/// The record entries of a map, in ascending key order.
fn records_of(entries: &BTreeMap<KeyBytes, Entry>) -> Vec<DeviceEntry> {
    entries.values().copied().map(Entry::to_record).collect()
}

/// The devices of a verified list: `received` alone for a first list,
/// otherwise the join with what the verifier `known` holds, or, if that join
/// would pass the cap, `known` with only the received tombstones
/// (`VerifiedDeviceList::verify`).
pub(super) fn join_known(
    known: Option<&DeviceSet>,
    received: DeviceSet,
) -> Result<DeviceSet, RecordError> {
    let Some(known) = known else {
        return Ok(received);
    };
    known
        .merge(&received)
        .or_else(|_over_the_cap| Ok(DeviceSet(with_revocations_of(&known.0, &received.0)?)))
}
