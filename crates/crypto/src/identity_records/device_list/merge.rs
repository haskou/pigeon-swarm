// SPDX-License-Identifier: AGPL-3.0-only
//! The merge rules over the keyed entries (module documentation of
//! `device_list`): a per-key join under the checkpoints of both sides, and the
//! revocations-only fallback.

use super::DeviceSet;
use super::entry::{Entry, EntryState};
use super::reload::PinnedView;
use crate::error::RecordError;

impl Entry {
    /// The join of two entries of one key (module documentation; ADR 0011
    /// section 2.6, merge list, point 3): the smallest id of both sides;
    /// revoked if either side is; else listed if a listed side carries that
    /// id, else pinned; the smaller `added_at` (point 7.3). So a pin is lifted
    /// only by a listed entry at or below its id, and never by another pin.
    pub(super) fn join(self, other: Self) -> Self {
        let device_id = self.device_id.min(other.device_id);
        let listed_at_the_id =
            |entry: Self| entry.state == EntryState::Listed && entry.device_id == device_id;
        let state = if self.is_revoked() || other.is_revoked() {
            EntryState::Revoked
        } else if listed_at_the_id(self) || listed_at_the_id(other) {
            EntryState::Listed
        } else {
            EntryState::Pinned
        };
        Self {
            key: self.key,
            device_id,
            state,
            added_at: self.added_at.min(other.added_at),
        }
    }
}

/// The join of two sets, without the cap (spec §3.10.4 point 7.3): the
/// entries joined per key, a key revoked when either side revokes it by a
/// tombstone or by its floor ([`DeviceSet::revokes`], with the joined
/// `added_at`), the larger floor and count, and no tombstone left below the
/// floor.
pub(super) fn join(ours: &DeviceSet, theirs: &DeviceSet) -> DeviceSet {
    let mut entries = ours.entries.clone();
    for (key_bytes, entry) in &theirs.entries {
        entries
            .entry(*key_bytes)
            .and_modify(|current| *current = current.join(*entry))
            .or_insert(*entry);
    }
    for entry in entries.values_mut() {
        if ours.revokes(&entry.key, entry.added_at) || theirs.revokes(&entry.key, entry.added_at) {
            entry.state = EntryState::Revoked;
        }
    }
    DeviceSet {
        entries,
        checkpoint: ours.checkpoint.joined(theirs.checkpoint),
    }
    .canonical()
}

/// `ours` with the revocations of `theirs` applied by the rule of the stale
/// step (`PinnedView::learn`: the same code as the node's), and nothing else
/// added: the fallback of a contact whose join would pass the cap
/// (`VerifiedDeviceList::verify`). A key `ours` holds is revoked; a key it
/// lacks is added as revoked while there is room under the cap (ADR 0011
/// section 2.6, merge list, point 6.3: a revocation the contact has room for is never
/// dropped, or a later list that lists the key would make it active); the
/// revocations the floor of `theirs` implies count (point 7.6). An
/// addition the contact cannot hold is not trusted. The pins of `ours` go
/// through the one view of `reload` (a pin counts for the room, a tombstone of
/// a pinned key is new, and every other pin is kept: the fallback never lifts
/// a pin).
///
/// # Errors
///
/// [`RecordError::DeviceListFull`] never for sets that came from
/// `DeviceSet`; the stale step's functions are fallible.
fn with_revocations_of(ours: &DeviceSet, theirs: &DeviceSet) -> Result<DeviceSet, RecordError> {
    let (_, devices) = PinnedView::of(ours).learn(theirs)?;
    Ok(devices)
}

/// The devices of a verified list: `received` alone for a first list,
/// otherwise the join with what the verifier `known` holds, or, if that join
/// would pass the cap (pins count), `known` with only the received tombstones
/// (`VerifiedDeviceList::verify`).
pub(super) fn join_known(
    known: Option<&DeviceSet>,
    received: DeviceSet,
) -> Result<DeviceSet, RecordError> {
    let Some(known) = known else {
        return Ok(received);
    };
    // `merge` fails only over the cap; either way the fallback is the safe side.
    known
        .merge(&received)
        .or_else(|_| with_revocations_of(known, &received))
}

#[cfg(test)]
mod tests {
    //! The cap fallback of [`join_known`] with real device keys. The verify
    //! path through the fallback, signatures included, is in
    //! `tests/held_entry_count.rs`; the fallback runs after both signatures, so
    //! this module calls the join itself.

    use pigeon_proto::identity_records::MAX_DEVICE_ENTRIES;

    use super::join_known;
    use crate::device::DeviceId;
    use crate::device_auth::DeviceAuthPublicKey;
    use crate::identity_records::device_list::{DeviceSet, DeviceStatus};
    use crate::mothers::device_auth_public_key;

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
        let pool: Vec<DeviceAuthPublicKey> =
            (0..held_len).map(|_| device_auth_public_key()).collect();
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
        let mut unknown = [
            device_auth_public_key(),
            device_auth_public_key(),
            device_auth_public_key(),
        ];
        unknown.sort_by_key(DeviceAuthPublicKey::serialize);
        let mut received_entries = revoked_under_one(&pool[1..held_len - 1]);
        received_entries.push((2, active, true));
        received_entries.extend(unknown.map(|key| (1, key, true)));
        let held = set_of(&held_entries);
        let joined =
            join_known(Some(&held), set_of(&received_entries)).expect("the fallback joins");
        for kept in &unknown[..2] {
            assert!(
                matches!(joined.status(kept), Some(DeviceStatus::Revoked(_))),
                "a tombstone the contact has room for is kept"
            );
        }
        let dropped = unknown[2];
        assert_eq!(
            joined.status(&dropped),
            None,
            "the key past the room is dropped, in ascending key order"
        );

        let later = set_of(&[(7, dropped, false)]);
        let after = join_known(Some(&joined), later).expect("the fallback joins");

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
