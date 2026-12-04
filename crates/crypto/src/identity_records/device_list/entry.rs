// SPDX-License-Identifier: AGPL-3.0-only
//! The stored form of one device key: its entry, and the conversion to and from
//! the `DeviceList` record's entries (for one key, and for a whole set).
//!
//! Reusing an id is safe (decision S2, ADR 0011 section 2.6): libsignal finds a
//! session by (name, device id) and checks only the shared identity key, but a
//! device-bound session is opened with a `RemoteDevice` whose address name
//! hashes the device key, so a session with the revoked holder of an id is
//! never found for the new holder. Pinned entries (merge list, points 3 and 4)
//! exist only in a contact's reloaded list (`reload`); no pin leaves this crate
//! on the wire: its record entry is a tombstone ([`Entry::to_record`]) and the
//! signer refuses a set that holds one. Notes: ADR 0011 section 2.6.8,
//! `device_list/entry.rs`.

use std::collections::BTreeMap;

use pigeon_proto::identity_records::{
    DEVICE_AUTH_PUBLIC_KEY_BYTES, DeviceEntry, DeviceList, DeviceState,
};

use super::DeviceSet;
use super::checkpoint::Checkpoint;
use crate::device::DeviceId;
use crate::device_auth::DeviceAuthPublicKey;
use crate::error::RecordError;

/// The bytes of a device key, the order of the list.
pub(super) type KeyBytes = [u8; DEVICE_AUTH_PUBLIC_KEY_BYTES];

/// The `added_at` of a key that no signed list carries yet: an owner's new
/// addition before it is signed, and a key a stored form gives without its
/// `added_at`. Above every floor, so no floor revokes or drops it, and the
/// smaller side wins every join; the signer writes the version of the list
/// that adds it (spec §3.10.4 point 7.1).
pub(in crate::identity_records) const UNSIGNED_ADDED_AT: u64 = u64::MAX;

/// What one key is in a set.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(super) enum EntryState {
    /// Listed by a list: it may hold its id.
    Listed,
    /// Live, but held back by a contact's reload: it takes part in the choice
    /// of its id and never holds it (a pinned winner leaves the id with no
    /// active key). Lifted only by a newer joined list that lists the key
    /// under an id at or below the pinned one (`Entry::join`).
    Pinned,
    /// Revoked for good.
    Revoked,
}

/// The `added_at` that `entries` give `key`, or `None` when they do not hold it:
/// the one lookup of `DeviceSet::added_at` and `ObservedSet::added_at`.
pub(super) fn added_at_of(
    entries: &BTreeMap<KeyBytes, Entry>,
    key: &DeviceAuthPublicKey,
) -> Option<u64> {
    entries.get(&key.serialize()).map(|entry| entry.added_at)
}

/// One key's entry: the id it was added under, its state and the version of
/// the first list that listed it.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(super) struct Entry {
    pub(super) key: DeviceAuthPublicKey,
    pub(super) device_id: DeviceId,
    pub(super) state: EntryState,
    pub(super) added_at: u64,
}

impl Entry {
    /// A listed entry of `key` under `device_id` (an owner's addition, first
    /// listed by the list that signs it).
    pub(super) const fn listed(key: DeviceAuthPublicKey, device_id: DeviceId) -> Self {
        Self {
            key,
            device_id,
            state: EntryState::Listed,
            added_at: UNSIGNED_ADDED_AT,
        }
    }

    /// Whether the key is revoked.
    pub(super) const fn is_revoked(&self) -> bool {
        matches!(self.state, EntryState::Revoked)
    }

    /// Whether the key is pinned.
    pub(super) const fn is_pinned(&self) -> bool {
        matches!(self.state, EntryState::Pinned)
    }

    /// The record entry of this key. A pin is written as a tombstone: the
    /// fail-closed form for any path that would put it on the wire.
    pub(super) fn to_record(self) -> DeviceEntry {
        DeviceEntry {
            auth_public_key: self.key.serialize(),
            device_id: self.device_id.get(),
            state: match self.state {
                EntryState::Listed => DeviceState::Listed,
                EntryState::Pinned | EntryState::Revoked => DeviceState::Revoked,
            },
            added_at: self.added_at,
        }
    }

    /// The entry of a decoded record entry, with its key and id validated. A
    /// record holds no pin.
    pub(super) fn from_record(record: &DeviceEntry) -> Result<Self, RecordError> {
        let key = DeviceAuthPublicKey::from_serialized(&record.auth_public_key)
            .map_err(|_| RecordError::InvalidKey)?;
        let device_id = DeviceId::new(record.device_id).map_err(|_| RecordError::InvalidKey)?;
        Ok(Self {
            key,
            device_id,
            state: if record.state == DeviceState::Revoked {
                EntryState::Revoked
            } else {
                EntryState::Listed
            },
            added_at: record.added_at,
        })
    }
}

impl DeviceSet {
    /// The record entries, in ascending key order (the order the layout needs).
    pub(in crate::identity_records) fn entries(&self) -> Vec<DeviceEntry> {
        self.entries
            .values()
            .copied()
            .map(Entry::to_record)
            .collect()
    }

    /// The set of decoded entries under `checkpoint`, with every key
    /// validated (ADR 0001 section 2.9 point 4: device keys get the identity
    /// key's canonical-form check).
    pub(in crate::identity_records) fn from_entries(
        entries: &[DeviceEntry],
        checkpoint: Checkpoint,
    ) -> Result<Self, RecordError> {
        let mut set = BTreeMap::new();
        for record in entries {
            let entry = Entry::from_record(record)?;
            set.insert(entry.key.serialize(), entry);
        }
        Ok(Self {
            entries: set,
            checkpoint,
        })
    }

    /// The set of a decoded `DeviceList`: its entries under its checkpoint.
    pub(in crate::identity_records) fn from_list(list: &DeviceList) -> Result<Self, RecordError> {
        Self::from_entries(&list.devices, Checkpoint::of(list))
    }

    /// Whether the set holds a pinned entry (the signer refuses such a set).
    pub(super) fn holds_a_pin(&self) -> bool {
        self.entries.values().any(Entry::is_pinned)
    }
}

#[cfg(test)]
mod tests {
    //! The record entry of a pin, and the join of entries with pins (ADR 0011
    //! section 2.6, merge list, point 3), with real device keys.

    use pigeon_proto::identity_records::DeviceState;
    use proptest::prelude::*;
    use proptest::test_runner::Config;

    use super::{Entry, EntryState};
    use crate::device::DeviceId;
    use crate::device_auth::DeviceAuthPublicKey;
    use crate::mothers::device_auth_public_key;

    fn entry(key: DeviceAuthPublicKey, number: u8, state: EntryState) -> Entry {
        Entry {
            key,
            device_id: DeviceId::new(number).expect("valid id"),
            state,
            added_at: 1,
        }
    }

    #[test]
    fn a_pinned_entry_converts_to_a_tombstone() {
        let record = entry(device_auth_public_key(), 4, EntryState::Pinned).to_record();

        assert_eq!(record.state, DeviceState::Revoked);
        assert_eq!(record.device_id, 4);
        assert_eq!(
            entry(device_auth_public_key(), 4, EntryState::Listed)
                .to_record()
                .state,
            DeviceState::Listed
        );
    }

    #[test]
    fn a_pin_is_lifted_only_by_a_listed_entry_at_or_below_its_id() {
        let key = device_auth_public_key();
        let pin = entry(key, 5, EntryState::Pinned);
        for (listed_id, expected) in [
            (4, entry(key, 4, EntryState::Listed)),
            (5, entry(key, 5, EntryState::Listed)),
            (6, entry(key, 5, EntryState::Pinned)),
        ] {
            let listed = entry(key, listed_id, EntryState::Listed);
            assert_eq!(pin.join(listed), expected, "listed at {listed_id}");
            assert_eq!(listed.join(pin), expected, "listed at {listed_id}");
        }
        // A pin never lifts a pin.
        assert_eq!(
            pin.join(entry(key, 2, EntryState::Pinned)),
            entry(key, 2, EntryState::Pinned)
        );
    }

    #[test]
    fn a_revoked_side_wins_and_gives_the_smallest_id_of_all_sides() {
        let key = device_auth_public_key();
        let revoked = entry(key, 7, EntryState::Revoked);
        for other in [EntryState::Listed, EntryState::Pinned] {
            assert_eq!(
                revoked.join(entry(key, 2, other)),
                entry(key, 2, EntryState::Revoked)
            );
            assert_eq!(
                entry(key, 2, other).join(revoked),
                entry(key, 2, EntryState::Revoked)
            );
        }
    }

    fn state() -> impl Strategy<Value = EntryState> {
        prop_oneof![
            Just(EntryState::Listed),
            Just(EntryState::Pinned),
            Just(EntryState::Revoked),
        ]
    }

    fn side() -> impl Strategy<Value = (u8, EntryState)> {
        (1_u8..=127, state())
    }

    fn config() -> Config {
        // No regression files in the source tree.
        Config {
            cases: 512,
            failure_persistence: None,
            ..Config::default()
        }
    }

    proptest! {
        #![proptest_config(config())]

        /// The join of one key's entries is commutative, associative and
        /// idempotent over all three states, and its id is the smallest id of
        /// all sides, revoked ones included.
        #[test]
        fn the_entry_join_with_pins_is_a_semilattice(a in side(), b in side(), c in side()) {
            let key = device_auth_public_key();
            let [a, b, c] = [a, b, c].map(|(number, state)| entry(key, number, state));
            prop_assert_eq!(a.join(b), b.join(a));
            prop_assert_eq!(a.join(b).join(c), a.join(b.join(c)));
            prop_assert_eq!(a.join(a), a);
            prop_assert_eq!(a.join(b).device_id, a.device_id.min(b.device_id));
        }
    }
}
