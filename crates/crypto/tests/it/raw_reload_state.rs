// SPDX-License-Identifier: AGPL-3.0-only
//! The two steps of a read of the stored state of a contact (ADR 0011 section 2.6.7): the layout
//! of the sets with no key checked, under every rule the typed state holds, and then the check of
//! the keys that leave, counted by key checks and never by a clock.

// Integration tests are separate crates, so the `allow-*-in-tests` keys of
// `clippy.toml` do not reach their helper functions: a failed setup is a test
// failure, so panicking is the right behaviour here.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::collections::BTreeSet;

use pigeon_crypto::account::AccountId;
use pigeon_crypto::device::DeviceId;
use pigeon_crypto::device_auth::DeviceAuthPublicKey;
use pigeon_crypto::error::RecordError;
use pigeon_crypto::identity_records::device_list::reload::{
    StoredReloadState, raw::RawReloadState,
};
use pigeon_crypto::mothers::{self, device_auth_public_key};
use pigeon_crypto::work_count;
use pigeon_store_charter::StoreCharter;

const KEY_LEN: usize = 33;
/// The entries a state holds at most, all sets together.
const MAX_ENTRIES: usize = 1024;

type Key = [u8; KEY_LEN];

/// The device ids and the keys of one set.
type Pairs = Vec<(u8, Key)>;

/// A fault of a stored state: its name, the rows that hold it and the refusal.
type Fault = (&'static str, Rows, RecordError);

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

/// The keys under the ids 1 to 127 in turn.
fn pairs(keys: &[Key]) -> Pairs {
    (1..=127_u8).cycle().zip(keys.iter().copied()).collect()
}

/// The parts of a stored state as a row holds them.
#[derive(Clone, Default)]
struct Rows {
    revoked: Pairs,
    guard: Option<(Pairs, Pairs)>,
    floor: u64,
    compacted_count: u32,
    added_at: Vec<(Key, u64)>,
}

impl Rows {
    /// The state of these sets, each key with the `added_at` 9, no floor.
    fn of(revoked: &[Key], allowed: &[Key], pinned: &[Key]) -> Self {
        Self {
            revoked: pairs(revoked),
            guard: Some((pairs(allowed), pairs(pinned))),
            added_at: [revoked, allowed, pinned]
                .concat()
                .into_iter()
                .map(|key| (key, 9))
                .collect(),
            ..Self::default()
        }
    }

    fn edited(mut self, edit: impl FnOnce(&mut Self)) -> Self {
        edit(&mut self);
        self
    }

    /// The rows with `edit` made on the allowed and the pinned pairs.
    fn edited_guard(self, edit: impl FnOnce(&mut Pairs, &mut Pairs)) -> Self {
        self.edited(|rows| {
            let (allowed, pinned) = rows.guard.as_mut().unwrap();
            edit(allowed, pinned);
        })
    }

    /// The first step of a read of the rows.
    fn raw(&self) -> Result<RawReloadState, RecordError> {
        let set = |pairs: &[(u8, Key)]| {
            pairs
                .iter()
                .map(|(id, key)| (DeviceId::new(*id).unwrap(), *key))
                .collect::<Vec<_>>()
        };
        RawReloadState::from_rows(
            set(&self.revoked),
            self.guard
                .as_ref()
                .map(|(allowed, pinned)| (set(allowed), set(pinned))),
            self.floor,
            self.compacted_count,
            &self.added_at,
            &StoreCharter::mint(),
        )
    }

    /// The state the typed maker gives for the same values.
    fn typed(&self) -> Result<StoredReloadState, RecordError> {
        let key = |bytes: &Key| DeviceAuthPublicKey::from_serialized(bytes).unwrap();
        let set = |pairs: &[(u8, Key)]| {
            pairs
                .iter()
                .map(|(id, bytes)| (DeviceId::new(*id).unwrap(), key(bytes)))
                .collect::<Vec<_>>()
        };
        StoredReloadState::from_store(
            &account(),
            set(&self.revoked),
            self.guard
                .as_ref()
                .map(|(allowed, pinned)| (set(allowed), set(pinned))),
            self.floor,
            self.compacted_count,
            self.added_at
                .iter()
                .map(|(bytes, at)| (key(bytes), *at))
                .collect(),
            &StoreCharter::mint(),
        )
    }
}

/// The canonical key checks `work` made.
fn key_checks<T>(work: impl FnOnce() -> T) -> (T, u32) {
    work_count::reset();
    let done = work();
    (done, work_count::take().canonical_key_checks)
}

/// `key` with bit 255 set: the other encoding of the same point, with the right type byte.
fn twin(mut key: Key) -> Key {
    key[KEY_LEN - 1] |= 0x80;
    key
}

/// The device address hash of each of `keys`, as the session names of an account give them.
fn hashes(keys: &[Key]) -> BTreeSet<[u8; 32]> {
    keys.iter()
        .map(|key| {
            DeviceAuthPublicKey::from_serialized(key)
                .unwrap()
                .device_address_hash()
        })
        .collect()
}

/// Rows of two keys in each set that break no rule.
fn valid(keys: &[Key]) -> Rows {
    Rows::of(&keys[..2], &keys[2..4], &keys[4..6])
}

/// [`valid`] with the highest floor that covers no key: the `added_at` of every key.
fn floored(keys: &[Key]) -> Rows {
    valid(keys).edited(|rows| {
        rows.floor = 9;
        rows.compacted_count = 3;
    })
}

#[test]
fn the_raw_and_the_typed_path_make_the_same_state() {
    let keys = ascending(MAX_ENTRIES);
    let plain = Rows {
        guard: None,
        added_at: vec![(keys[0], 9), (keys[1], 9)],
        ..valid(&keys)
    };
    let full = Rows::of(&keys[..512], &keys[512..639], &keys[639..]);
    for (name, rows) in [
        ("three sets", valid(&keys)),
        ("a floor at the added_at of every key", floored(&keys)),
        ("no guard", plain),
        ("the entry cap", full),
        ("the pinned cap", Rows::of(&[], &[], &keys)),
        ("the revoked cap", Rows::of(&keys, &[], &[])),
        ("nothing held", Rows::default()),
    ] {
        let typed = rows
            .typed()
            .unwrap_or_else(|error| panic!("{name}: {error}"));
        let raw = rows.raw().unwrap_or_else(|error| panic!("{name}: {error}"));
        assert!(raw.checked(&account()) == Ok(typed), "{name}: one state");
    }
}

/// The faults of the sets: too many entries, another order, a key or an id held twice.
fn faults_of_the_sets(keys: &[Key]) -> Vec<Fault> {
    let full = RecordError::DeviceListFull;
    let order = RecordError::InvalidJoinState;
    let known = RecordError::DeviceKeyKnown;
    let valid = || valid(keys);
    vec![
        ("1 025 revoked", Rows::of(keys, &[], &[]), full),
        ("1 025 pinned", Rows::of(&[], &[], keys), full),
        ("128 allowed", Rows::of(&[], &keys[..128], &[]), full),
        (
            "1 025 in all",
            Rows::of(&keys[..512], &keys[512..639], &keys[639..]),
            full,
        ),
        (
            "revoked out of order",
            valid().edited(|rows| rows.revoked.reverse()),
            order,
        ),
        (
            "allowed out of order",
            valid().edited_guard(|allowed, _| allowed.reverse()),
            order,
        ),
        (
            "pinned out of order",
            valid().edited_guard(|_, pinned| pinned.reverse()),
            order,
        ),
        (
            "a key twice in a set",
            valid().edited(|rows| rows.revoked[1] = rows.revoked[0]),
            known,
        ),
        (
            "a key in two sets",
            valid().edited_guard(|allowed, pinned| pinned[0] = allowed[1]),
            known,
        ),
        (
            "two allowed keys under one id",
            valid().edited_guard(|allowed, _| allowed[1].0 = allowed[0].0),
            RecordError::DeviceIdTaken(1),
        ),
    ]
}

/// The faults of the checkpoint: its floor, its count and the `added_at` of the held keys.
fn faults_of_the_checkpoint(keys: &[Key]) -> Vec<Fault> {
    let broken = RecordError::InvalidJoinState;
    let valid = || valid(keys);
    vec![
        (
            "a floor without a count",
            valid().edited(|rows| rows.floor = 8),
            broken,
        ),
        (
            "a count without a floor",
            valid().edited(|rows| rows.compacted_count = 1),
            broken,
        ),
        (
            "an added_at of 0",
            valid().edited(|rows| rows.added_at[3].1 = 0),
            broken,
        ),
        (
            "a held key without its added_at",
            valid().edited(|rows| rows.added_at.truncate(5)),
            broken,
        ),
        (
            "an added_at of a key that is not held",
            valid().edited(|rows| rows.added_at.push((keys[9], 9))),
            broken,
        ),
        (
            "two entries of one key",
            valid().edited(|rows| rows.added_at.push(rows.added_at[0])),
            RecordError::DeviceKeyKnown,
        ),
        (
            "a revoked key the floor covers",
            floored(keys).edited(|rows| rows.floor = 10),
            broken,
        ),
    ]
}

#[test]
fn the_raw_and_the_typed_path_refuse_the_same_states() {
    let keys = ascending(MAX_ENTRIES + 1);
    let faults = faults_of_the_sets(&keys)
        .into_iter()
        .chain(faults_of_the_checkpoint(&keys));
    for (name, rows, expected) in faults {
        assert_eq!(rows.typed().err(), Some(expected), "typed: {name}");
        assert_eq!(rows.raw().err(), Some(expected), "raw: {name}");
    }
}

/// The one rule the typed path cannot break: its keys have the type byte by construction.
#[test]
fn a_key_of_another_type_is_refused_by_the_layout_in_every_set() {
    let keys = ascending(3);
    for index in 0..keys.len() {
        let mut keys = keys.clone();
        keys[index][0] = 0x06;
        let rows = Rows::of(&keys[..1], &keys[1..2], &keys[2..]);
        let (refused, checks) = key_checks(|| rows.raw().err());
        assert_eq!(refused, Some(RecordError::InvalidJoinState), "set {index}");
        assert_eq!(checks, 0, "set {index}");
    }
}

#[test]
fn more_than_1024_entries_are_refused_with_no_key_check() {
    let keys = ascending(MAX_ENTRIES + 1);
    let over = Rows::of(&keys[..512], &keys[512..639], &keys[639..]);
    let (refused, checks) = key_checks(|| over.raw().err());
    assert_eq!(refused, Some(RecordError::DeviceListFull));
    assert_eq!(checks, 0);
    // Control: the cap itself is read with no key check, and each key is then checked once.
    let full = Rows::of(&keys[..512], &keys[512..639], &keys[639..MAX_ENTRIES]);
    let (raw, checks) = key_checks(|| full.raw().unwrap());
    assert_eq!(checks, 0);
    let account = account();
    let (checked, checks) = key_checks(|| raw.checked(&account));
    assert!(checked.is_ok());
    assert_eq!(checks, u32::try_from(MAX_ENTRIES).unwrap());
}

#[test]
fn a_key_that_is_not_canonical_passes_the_layout_and_is_refused_by_the_check() {
    let keys = ascending(3);
    for index in 0..keys.len() {
        let mut keys = keys.clone();
        keys[index] = twin(keys[index]);
        let rows = Rows::of(&keys[..1], &keys[1..2], &keys[2..]);
        assert_eq!(
            rows.raw().unwrap().checked(&account()).err(),
            Some(RecordError::InvalidJoinState),
            "set {index}"
        );
    }
}

#[test]
fn revoked_in_checks_only_the_hits() {
    let keys = ascending(8);
    let rows = Rows::of(&keys[..5], &keys[5..6], &keys[6..7]);
    let raw = rows.raw().unwrap();
    let found = |held: &BTreeSet<[u8; 32]>| {
        let (found, checks) = key_checks(|| raw.revoked_in(held));
        let found: Vec<Key> = found.iter().map(DeviceAuthPublicKey::serialize).collect();
        (found, checks)
    };

    assert_eq!(found(&BTreeSet::new()), (vec![], 0), "no session");
    // An allowed key, a pinned key and a key the state does not hold are no revoked key.
    assert_eq!(found(&hashes(&keys[5..])), (vec![], 0), "no hit");
    assert_eq!(
        found(&hashes(&[keys[1], keys[3], keys[7]])),
        (vec![keys[1], keys[3]], 2),
        "two hits"
    );
}

#[test]
fn a_non_canonical_twin_of_a_held_key_is_no_hit() {
    let keys = ascending(2);
    let held = hashes(&keys);
    let bad = Rows::of(&[twin(keys[0]), keys[1]], &[], &[]).raw().unwrap();

    let (found, checks) = key_checks(|| bad.revoked_in(&held));

    // The twin has another hash; the good key beside it is found all the same.
    assert_eq!(found.len(), 1);
    assert_eq!(found[0].serialize(), keys[1]);
    assert_eq!(checks, 1);
    // Control: the key itself is a hit.
    let good = Rows::of(&keys, &[], &[]).raw().unwrap();
    assert_eq!(good.revoked_in(&held).len(), 2);
}
