// SPDX-License-Identifier: AGPL-3.0-only
//! The merge rules over the keyed entries (module documentation of
//! `device_list`): a per-key join, and the revocations-only fallback.

use std::collections::BTreeMap;

use pigeon_proto::identity_records::{DeviceEntry, MAX_DEVICE_ENTRIES};

use super::DeviceSet;
use super::entry::{Entry, KeyBytes};
use super::room::carried_freed_entries;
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
/// section 2.6, merge list, point 6.3: a revocation the contact has room for is never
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

/// The devices of a verified list and the freed entries it carries:
/// `received` alone for a first list (no freed entries), otherwise the join
/// with what the verifier `known` holds, or, if that join plus the freed
/// entries of `known` would pass the cap, `known` with only the received
/// tombstones (`VerifiedDeviceList::verify`). `known` is its devices and its
/// freed entries (`room`); the freed entries are carried, clamped to the room
/// the result leaves.
pub(super) fn join_known(
    known: Option<(&DeviceSet, usize)>,
    received: DeviceSet,
) -> Result<(DeviceSet, usize), RecordError> {
    let Some((known, freed_entries)) = known else {
        return Ok((received, 0));
    };
    // `merge` fails only over the cap; either way the fallback is the safe side.
    let fits = known
        .merge(&received)
        .ok()
        .filter(|merged| merged.0.len() + freed_entries <= MAX_DEVICE_ENTRIES);
    let devices = if let Some(merged) = fits {
        merged
    } else {
        DeviceSet(with_revocations_of(&known.0, &received.0)?)
    };
    let freed_entries = carried_freed_entries(freed_entries, devices.0.len());
    Ok((devices, freed_entries))
}

#[cfg(test)]
mod tests {
    //! The cap fallback of [`join_known`] with real device keys. The whole
    //! verify path, signatures included, is in `tests/it/contact_stale_lists.rs`;
    //! the fallback runs after both signatures, so this module calls the join
    //! itself.

    use pigeon_proto::identity_records::MAX_DEVICE_ENTRIES;

    use super::join_known;
    use crate::device::DeviceId;
    use crate::device_auth::{DeviceAuthKey, DeviceAuthPublicKey};
    use crate::identity_records::device_list::{DeviceSet, DeviceStatus};

    fn new_key() -> DeviceAuthPublicKey {
        DeviceAuthKey::generate_for_tests()
            .expect("key")
            .public_key()
            .expect("public")
    }

    fn id(number: u8) -> DeviceId {
        DeviceId::new(number).expect("valid id")
    }

    /// A set built by the owner's own operations: each `(id, key, revoked)` is
    /// added and, if revoked, revoked at once.
    fn set_of(entries: &[(u8, DeviceAuthPublicKey, bool)]) -> DeviceSet {
        let mut set = DeviceSet::new();
        for (number, key, revoked) in entries {
            set.add(id(*number), *key).expect("free id");
            if *revoked {
                set.revoke(key).expect("listed");
            }
        }
        set
    }

    /// ADR 0011 section 2.6, merge list, point 6.3: a tombstone the contact has no room
    /// for is dropped, and the key stays unknown to it. A later list that
    /// lists that key (an owner device that never saw the tombstone) must not
    /// make it active: the held set is full, so the join passes the cap and
    /// the fallback takes only tombstones, never a listed key.
    #[test]
    fn a_device_key_dropped_at_the_cap_never_becomes_active_under_a_later_list_that_lists_it() {
        let held_len = MAX_DEVICE_ENTRIES - 2;
        let pool: Vec<DeviceAuthPublicKey> = (0..held_len).map(|_| new_key()).collect();
        let revoked_under_one =
            |keys: &[DeviceAuthPublicKey]| -> Vec<(u8, DeviceAuthPublicKey, bool)> {
                keys.iter().map(|key| (1, *key, true)).collect()
            };
        // Held: every pool key revoked but the last, active under id 2.
        let active = pool[held_len - 1];
        let mut held_entries = revoked_under_one(&pool[..held_len - 1]);
        held_entries.push((2, active, false));
        // Received: drops the oldest key, revokes the active key and three
        // unknown keys; the union is one over the cap, with room for two.
        let mut unknown = [new_key(), new_key(), new_key()];
        unknown.sort_by_key(DeviceAuthPublicKey::serialize);
        let mut received_entries = revoked_under_one(&pool[1..held_len - 1]);
        received_entries.push((2, active, true));
        received_entries.extend(unknown.map(|key| (1, key, true)));
        let held = set_of(&held_entries);
        let (joined, _) =
            join_known(Some((&held, 0)), set_of(&received_entries)).expect("the fallback joins");
        let dropped = unknown[2];
        assert_eq!(
            joined.status(&dropped),
            None,
            "the key past the room is dropped, in ascending key order"
        );

        let later = set_of(&[(7, dropped, false)]);
        let (after, _) = join_known(Some((&joined, 0)), later).expect("the fallback joins");

        assert!(
            matches!(
                after.status(&dropped),
                None | Some(DeviceStatus::Revoked(_))
            ),
            "the dropped key is neither active nor standby: {:?}",
            after.status(&dropped)
        );
        assert_eq!(after.active_key(id(7)), None);
        assert_eq!(after.active(), Vec::new());
    }
}
