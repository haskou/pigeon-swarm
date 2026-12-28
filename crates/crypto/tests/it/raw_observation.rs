// SPDX-License-Identifier: AGPL-3.0-only
//! The two steps of a read of the stored observation of the own account (ADR 0027 section 10.2):
//! the layout of the observed set and of its anchor with no key checked, under every rule the
//! typed values hold, and then the check of the keys, once for each key of the set and never
//! again for the anchor. Counted by key checks and never by a clock.

// Integration tests are separate crates, so the `allow-*-in-tests` keys of
// `clippy.toml` do not reach their helper functions: a failed setup is a test
// failure, so panicking is the right behaviour here.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::collections::BTreeSet;

use pigeon_crypto::account::AccountId;
use pigeon_crypto::device_auth::DeviceAuthPublicKey;
use pigeon_crypto::identity_records::device_list::observation::{
    anchor::OwnDeviceAnchor, error::ObservationError, observed_set::ObservedSet,
    raw::RawObservation,
};
use pigeon_crypto::mothers::{self, device_auth_public_key};
use pigeon_crypto::work_count;

const KEY_LEN: usize = 33;
/// The keys an observed set holds at most.
const MAX_ENTRIES: usize = 1024;
const LISTED: u8 = 0x01;
const REVOKED: u8 = 0x02;

type Key = [u8; KEY_LEN];

fn account() -> AccountId {
    *mothers::account_keys_a().unwrap().account_id()
}

/// `count` distinct canonical keys in ascending order.
fn ascending(count: usize) -> Vec<Key> {
    let mut keys: Vec<Key> = (0..count)
        .map(|_| device_auth_public_key().serialize())
        .collect();
    keys.sort_unstable();
    keys
}

fn typed(key: &Key) -> DeviceAuthPublicKey {
    DeviceAuthPublicKey::from_serialized(key).unwrap()
}

/// `key` with bit 255 set: the other encoding of the same point, with the right type byte.
fn twin(mut key: Key) -> Key {
    key[KEY_LEN - 1] |= 0x80;
    key
}

/// The canonical key checks `work` made.
fn key_checks<T>(work: impl FnOnce() -> T) -> (T, u32) {
    work_count::reset();
    let done = work();
    (done, work_count::take().canonical_key_checks)
}

/// One entry of the set as its bytes hold it.
#[derive(Clone, Copy)]
struct Entry {
    key: Key,
    device_id: u8,
    state: u8,
    mark: u8,
    added_at: u64,
}

/// The parts of the two stored records, before they are bytes.
#[derive(Clone)]
struct Rows {
    /// The account the records are read for; made once, since its own keys count as checked.
    owner: AccountId,
    set_format: u8,
    account: [u8; 32],
    floor: u64,
    compacted_count: u32,
    entries: Vec<Entry>,
    /// The count the set names; `None`: the true one.
    set_count: Option<u16>,
    own_key_ids: Vec<u8>,
    set_trailer: Vec<u8>,
    anchor_format: u8,
    own_key: Key,
    listing_id: u8,
    tombstones: Vec<Key>,
    /// The count the anchor names; `None`: the true one.
    anchor_count: Option<u16>,
    anchor_trailer: Vec<u8>,
    full_version: Option<u64>,
}

impl Rows {
    /// The first of `keys` as the own key, listed under the id 1, and every other key revoked under
    /// the id 2 and in the baseline of the anchor. Each key has the `added_at` 9; no floor.
    fn of(keys: &[Key]) -> Self {
        let entry = |key: &Key, device_id, state| Entry {
            key: *key,
            device_id,
            state,
            mark: 0,
            added_at: 9,
        };
        let owner = account();
        Self {
            owner,
            set_format: 0x02,
            account: *owner.as_bytes(),
            floor: 0,
            compacted_count: 0,
            entries: std::iter::once(entry(&keys[0], 1, LISTED))
                .chain(keys[1..].iter().map(|key| entry(key, 2, REVOKED)))
                .collect(),
            set_count: None,
            own_key_ids: Vec::new(),
            set_trailer: Vec::new(),
            anchor_format: 0x01,
            own_key: keys[0],
            listing_id: 1,
            tombstones: keys[1..].to_vec(),
            anchor_count: None,
            anchor_trailer: Vec::new(),
            full_version: None,
        }
    }

    fn edited(mut self, edit: impl FnOnce(&mut Self)) -> Self {
        edit(&mut self);
        self
    }

    fn set_bytes(&self) -> Vec<u8> {
        let count = u16::try_from(self.entries.len()).unwrap();
        let mut bytes = vec![self.set_format];
        bytes.extend_from_slice(&self.account);
        bytes.extend_from_slice(&self.floor.to_be_bytes());
        bytes.extend_from_slice(&self.compacted_count.to_be_bytes());
        bytes.extend_from_slice(&self.set_count.unwrap_or(count).to_be_bytes());
        for entry in &self.entries {
            bytes.extend_from_slice(&entry.key);
            bytes.extend_from_slice(&[entry.device_id, entry.state, entry.mark]);
            bytes.extend_from_slice(&entry.added_at.to_be_bytes());
        }
        bytes.push(u8::try_from(self.own_key_ids.len()).unwrap());
        bytes.extend_from_slice(&self.own_key_ids);
        bytes.extend_from_slice(&self.set_trailer);
        bytes
    }

    fn anchor_bytes(&self) -> Vec<u8> {
        let count = u16::try_from(self.tombstones.len()).unwrap();
        let mut bytes = vec![self.anchor_format];
        bytes.extend_from_slice(&self.own_key);
        bytes.push(self.listing_id);
        bytes.extend_from_slice(&self.anchor_count.unwrap_or(count).to_be_bytes());
        for key in &self.tombstones {
            bytes.extend_from_slice(key);
        }
        bytes.extend_from_slice(&self.anchor_trailer);
        bytes
    }

    /// The layout step of the two records.
    fn raw(&self) -> Result<RawObservation, ObservationError> {
        RawObservation::from_rows(
            &self.set_bytes(),
            &self.anchor_bytes(),
            &self.owner,
            self.full_version,
        )
    }

    /// The full read of the two records.
    fn typed(&self) -> Result<(ObservedSet, OwnDeviceAnchor), ObservationError> {
        let set = ObservedSet::from_bytes(&self.set_bytes(), &self.owner, self.full_version)?;
        let anchor = OwnDeviceAnchor::from_bytes(&self.anchor_bytes(), &set)?;
        Ok((set, anchor))
    }
}

#[test]
fn an_anchor_reuses_the_keys_of_the_set() {
    let keys = ascending(MAX_ENTRIES);
    let rows = Rows::of(&keys);
    let (set, checks) =
        key_checks(|| ObservedSet::from_bytes(&rows.set_bytes(), &rows.owner, None).unwrap());
    assert_eq!(checks, 1024, "each key of the set once");

    let (anchor, checks) =
        key_checks(|| OwnDeviceAnchor::from_bytes(&rows.anchor_bytes(), &set).unwrap());

    assert_eq!(checks, 0, "the keys of the set, not checked again");
    assert_eq!(anchor.own_key(), &typed(&keys[0]));
    assert_eq!(
        anchor.baseline_tombstones(),
        keys[1..].iter().map(typed).collect::<Vec<_>>()
    );
    // A key that is not in the set refuses the anchor: a key of the baseline, the own key, and
    // the other encoding of a key the set holds.
    let outside = device_auth_public_key().serialize();
    let mut with_outside = keys[1..].to_vec();
    with_outside[1022] = outside;
    with_outside.sort_unstable();
    let mut with_twin = keys[1..].to_vec();
    with_twin[1022] = twin(keys[1023]);
    for (name, broken) in [
        (
            "a baseline key",
            rows.clone().edited(|rows| rows.tombstones = with_outside),
        ),
        (
            "the own key",
            rows.clone().edited(|rows| {
                rows.own_key = outside;
                rows.tombstones.clear();
            }),
        ),
        (
            "another encoding",
            rows.clone().edited(|rows| rows.tombstones = with_twin),
        ),
    ] {
        let (refused, checks) =
            key_checks(|| OwnDeviceAnchor::from_bytes(&broken.anchor_bytes(), &set).err());
        assert_eq!(refused, Some(ObservationError::InvalidAnchor), "{name}");
        assert_eq!(checks, 0, "{name}");
    }
}

/// A fault of one record: its name and the edit that makes it.
type Fault = (&'static str, fn(&mut Rows));

/// The faults of the bytes of the observed set.
const FAULTS_OF_THE_SET: &[Fault] = &[
    ("another format", |rows| rows.set_format = 0x01),
    ("another account", |rows| rows.account[0] ^= 1),
    ("a floor without a count", |rows| rows.compacted_count = 0),
    ("a count without a floor", |rows| rows.floor = 0),
    ("no entry", |rows| rows.entries.clear()),
    ("one entry too few", |rows| rows.set_count = Some(4)),
    ("one entry too many", |rows| rows.set_count = Some(2)),
    ("the entries out of order", |rows| rows.entries.reverse()),
    ("a key twice", |rows| rows.entries[1] = rows.entries[0]),
    ("a key of another type", |rows| {
        rows.entries[2].key[0] = 0x06;
    }),
    ("the device id 0", |rows| rows.entries[1].device_id = 0),
    ("the device id 128", |rows| rows.entries[1].device_id = 128),
    ("an unknown state", |rows| rows.entries[1].state = 0x03),
    ("an unknown mark", |rows| rows.entries[1].mark = 0x02),
    ("an added_at of 0", |rows| rows.entries[1].added_at = 0),
    ("own ids out of order", |rows| rows.own_key_ids = vec![4, 3]),
    ("the own id 128", |rows| rows.own_key_ids = vec![128]),
    ("a byte after the end", |rows| rows.set_trailer.push(0)),
    ("a version of a notice of a full set", |rows| {
        rows.full_version = Some(3);
    }),
];

/// The faults of the bytes of the anchor, and of the two records together.
const FAULTS_OF_THE_ANCHOR: &[Fault] = &[
    ("another format", |rows| rows.anchor_format = 0x02),
    ("the listing id 0", |rows| rows.listing_id = 0),
    ("the listing id 128", |rows| rows.listing_id = 128),
    ("one key too few", |rows| rows.anchor_count = Some(3)),
    ("one key too many", |rows| rows.anchor_count = Some(1)),
    ("a byte after the end", |rows| rows.anchor_trailer.push(0)),
    ("the baseline out of order", |rows| {
        rows.tombstones.reverse();
    }),
    ("a baseline key twice", |rows| {
        rows.tombstones[1] = rows.tombstones[0];
    }),
    ("the own key in the baseline", |rows| {
        rows.entries[0].state = REVOKED;
        rows.tombstones[0] = rows.own_key;
    }),
    ("an own key the set does not hold", |rows| {
        rows.own_key[1] ^= 1;
        rows.tombstones.clear();
    }),
    ("a baseline key the set does not hold", |rows| {
        rows.tombstones[1][KEY_LEN - 1] ^= 0x01;
        rows.tombstones.sort_unstable();
    }),
    ("a baseline key the set lists", |rows| {
        rows.entries[1].state = LISTED;
    }),
    ("a marked own key", |rows| rows.entries[0].mark = 1),
    ("the listing id among the own ids", |rows| {
        rows.own_key_ids = vec![1];
    }),
    ("a revoked key the floor covers", |rows| {
        rows.floor = 10;
        rows.compacted_count = 1;
    }),
];

/// [`Rows::of`] three keys, with a mark, own ids and the highest floor that covers no key.
fn valid(keys: &[Key]) -> Rows {
    Rows::of(&keys[..3]).edited(|rows| {
        rows.entries[2].mark = 1;
        rows.own_key_ids = vec![3, 4];
        rows.floor = 9;
        rows.compacted_count = 2;
    })
}

#[test]
fn the_layout_of_the_observed_set_refuses_each_fault() {
    let keys = ascending(3);
    let accepted = valid(&keys);
    let (raw, checks) = key_checks(|| accepted.raw().is_ok());
    assert!(raw && accepted.typed().is_ok(), "control: no fault");
    assert_eq!(checks, 0);
    for (faults, refusal) in [
        (FAULTS_OF_THE_SET, ObservationError::InvalidObservedSet),
        (FAULTS_OF_THE_ANCHOR, ObservationError::InvalidAnchor),
    ] {
        for (name, fault) in faults {
            let rows = valid(&keys).edited(fault);
            let (refused, checks) = key_checks(|| rows.raw().err());
            assert_eq!(refused, Some(refusal), "layout: {name}");
            assert_eq!(checks, 0, "layout: {name}");
            assert_eq!(rows.typed().err(), Some(refusal), "full read: {name}");
        }
    }
}

/// What a floor and a mark leave alone: a listed key and the own key, revoked or not, below the
/// floor, and a mark of a listed key.
#[test]
fn a_floor_refuses_no_listed_key_and_no_own_key() {
    let keys = ascending(4);
    let rows = Rows::of(&keys).edited(|rows| {
        rows.floor = 9;
        rows.compacted_count = 1;
        rows.entries[0].state = REVOKED;
        rows.entries[0].added_at = 1;
        rows.entries[1].state = LISTED;
        rows.entries[1].added_at = 1;
        rows.entries[1].mark = 1;
        rows.tombstones.remove(0);
    });

    assert!(rows.raw().is_ok());
    assert!(rows.typed().is_ok());
}

#[test]
fn a_set_of_more_than_1024_entries_is_refused_with_no_key_check() {
    let keys = ascending(MAX_ENTRIES + 1);
    let over = Rows::of(&keys);

    let (refused, checks) = key_checks(|| over.raw().err());

    assert_eq!(refused, Some(ObservationError::InvalidObservedSet));
    assert_eq!(checks, 0);
    assert_eq!(
        over.typed().err(),
        Some(ObservationError::InvalidObservedSet)
    );
    assert!(Rows::of(&keys[..MAX_ENTRIES]).raw().is_ok(), "control");
}

/// 127 ids are every id there is, so the listing id is one of them: the set is in its layout and
/// matches no anchor.
#[test]
fn an_own_key_marked_under_every_id_is_a_set_that_matches_no_anchor() {
    let rows = Rows::of(&ascending(2)).edited(|rows| rows.own_key_ids = (1..=127).collect());

    assert!(ObservedSet::from_bytes(&rows.set_bytes(), &rows.owner, None).is_ok());
    assert_eq!(rows.raw().err(), Some(ObservationError::InvalidAnchor));
}

#[test]
fn a_full_set_may_carry_the_version_of_its_notice() {
    let rows = Rows::of(&ascending(MAX_ENTRIES)).edited(|rows| rows.full_version = Some(3));

    assert!(rows.raw().is_ok());
    let (set, _) = rows.typed().unwrap();
    assert_eq!(set.observation_full_version(), Some(3));
}

#[test]
fn a_key_that_is_not_canonical_passes_the_layout_and_denies_what_the_set_revokes() {
    let keys = ascending(3);
    let rows = Rows::of(&keys).edited(|rows| {
        rows.entries[2].key = twin(keys[2]);
        rows.tombstones[1] = twin(keys[2]);
    });
    assert_eq!(
        rows.typed().err(),
        Some(ObservationError::InvalidObservedSet)
    );
    let (listed, revoked, damaged) = (typed(&keys[0]), typed(&keys[1]), typed(&keys[2]));

    let (raw, checks) = key_checks(|| rows.raw().unwrap());

    assert_eq!(checks, 0);
    assert!(raw.is_revoked(&revoked));
    assert!(!raw.is_revoked(&listed));
    assert!(
        !raw.is_revoked(&damaged),
        "the other encoding is another entry"
    );
}

#[test]
fn a_raw_observation_revokes_what_the_typed_set_revokes() {
    let keys = ascending(4);
    let rows = valid(&keys);
    let (raw, (set, _)) = (rows.raw().unwrap(), rows.typed().unwrap());
    for (name, key, added_at, expected) in [
        ("listed", &keys[0], 8, false),
        ("revoked", &keys[1], 9, true),
        ("not held, below the floor", &keys[3], 8, true),
        ("not held, at the floor", &keys[3], 9, false),
    ] {
        let key = typed(key);
        assert_eq!(raw.revokes(&key, added_at), expected, "{name}");
        assert_eq!(set.revokes(&key, added_at), expected, "typed: {name}");
        assert_eq!(raw.is_revoked(&key), set.is_revoked(&key), "{name}");
    }
}

#[test]
fn the_revoked_keys_in_a_held_set_are_the_only_ones_checked() {
    let keys = ascending(MAX_ENTRIES);
    let raw = Rows::of(&keys).raw().unwrap();
    let hashes = |keys: &[Key]| -> BTreeSet<[u8; 32]> {
        keys.iter()
            .map(|key| typed(key).device_address_hash())
            .collect()
    };
    let outside = device_auth_public_key().serialize();
    for (name, held, expected) in [
        ("nothing held", hashes(&[]), vec![]),
        ("a listed key", hashes(&keys[..1]), vec![]),
        ("a key the set does not hold", hashes(&[outside]), vec![]),
        ("one hit", hashes(&[keys[0], keys[7]]), vec![keys[7]]),
        ("two hits", hashes(&keys[8..10]), keys[8..10].to_vec()),
    ] {
        let (hits, checks) = key_checks(|| raw.revoked_in(&held));
        assert_eq!(
            hits,
            expected.iter().map(typed).collect::<Vec<_>>(),
            "{name}"
        );
        assert_eq!(usize::try_from(checks).unwrap(), expected.len(), "{name}");
    }
}

#[test]
fn a_non_canonical_twin_of_a_held_revoked_key_is_no_hit() {
    let keys = ascending(3);
    let rows = Rows::of(&keys).edited(|rows| {
        rows.entries[2].key = twin(keys[2]);
        rows.tombstones.truncate(1);
    });
    let held = [&keys[1], &keys[2]]
        .map(|key| typed(key).device_address_hash())
        .into();

    let hits = rows.raw().unwrap().revoked_in(&held);

    assert_eq!(hits, vec![typed(&keys[1])]);
}
