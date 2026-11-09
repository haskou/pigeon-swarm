// SPDX-License-Identifier: AGPL-3.0-only
//! The held entry count of `VerifiedDeviceList` (ADR 0011
//! section 2.6, merge list, points 4, 5 and 6.3): a reload that dropped
//! entries must not free room under `MAX_DEVICE_ENTRIES` that the held state
//! refused, so the cap decision of a join counts the entries a holder freed.
//!
//! Real `XEdDSA` and ML-DSA-65 keys, real device keys, real signatures
//! (`RecordSigner::device_list`); no doubles. The count is raised only through
//! `with_held_entry_count`, the way a verifier reloads the count it stored.

// Integration tests are separate crates, so the `allow-*-in-tests` keys of
// `clippy.toml` do not reach their helper functions (PS-111): a failed setup
// is a test failure, so panicking is the right behaviour here.
#![allow(clippy::unwrap_used, clippy::expect_used)]

mod support;

use pigeon_crypto::device::DeviceId;
use pigeon_crypto::device_auth::{DeviceAuthKey, DeviceAuthPublicKey};
use pigeon_crypto::error::RecordError;
use pigeon_crypto::identity_records::RecordSigner;
use pigeon_crypto::identity_records::device_list::{
    DeviceSet, DeviceStatus, StaleListOutcome, VerifiedDeviceList,
};
use pigeon_crypto::seed::Seed;
use pigeon_proto::identity_records::MAX_DEVICE_ENTRIES;
use support::SEED_V1;

struct Account {
    seed: Seed,
}

impl Account {
    fn new() -> Self {
        Self {
            seed: Seed::from_provisioning(SEED_V1).expect("canonical test seed"),
        }
    }

    /// The signed list `devices` at `version`, joined to `known` the way a
    /// contact joins it (`known` is `None` for a first list).
    fn receive(
        &self,
        version: u64,
        devices: &DeviceSet,
        known: Option<&VerifiedDeviceList>,
    ) -> VerifiedDeviceList {
        let identity = self.seed.identity().expect("identity");
        let identity_pq = self.seed.identity_pq().expect("pq identity");
        let signer = RecordSigner::new(&identity, &identity_pq).expect("signer");
        let bytes = signer.device_list(version, devices).expect("signed");
        VerifiedDeviceList::verify(&bytes, signer.keys(), known).expect("verifies")
    }

    /// A first list of a contact.
    fn first(&self, version: u64, devices: &DeviceSet) -> VerifiedDeviceList {
        self.receive(version, devices, None)
    }

    /// A newer list, joined to `held`.
    fn join_newer(
        &self,
        held: &VerifiedDeviceList,
        version: u64,
        devices: &DeviceSet,
    ) -> VerifiedDeviceList {
        self.receive(version, devices, Some(held))
    }

    /// What `held` learns from a list at or below its version.
    fn learn(
        &self,
        held: &VerifiedDeviceList,
        version: u64,
        devices: &DeviceSet,
    ) -> StaleListOutcome {
        let identity = self.seed.identity().expect("identity");
        let identity_pq = self.seed.identity_pq().expect("pq identity");
        let signer = RecordSigner::new(&identity, &identity_pq).expect("signer");
        let bytes = signer.device_list(version, devices).expect("signed");
        VerifiedDeviceList::learn_from_stale(&bytes, signer.keys(), held).expect("learns")
    }
}

fn new_key() -> DeviceAuthPublicKey {
    DeviceAuthKey::generate_for_tests()
        .expect("key")
        .public_key()
        .expect("public")
}

fn id(number: u8) -> DeviceId {
    DeviceId::new(number).expect("valid id")
}

/// A set of listed devices, each `(id, key)` added by the owner's operation.
fn listed(entries: &[(u8, DeviceAuthPublicKey)]) -> DeviceSet {
    let mut set = DeviceSet::new();
    for (number, key) in entries {
        set.add(id(*number), *key).expect("free id");
    }
    set
}

/// A set of listed devices plus the `revoked` keys, each listed under its id
/// and revoked at once.
fn listed_and_revoked(
    entries: &[(u8, DeviceAuthPublicKey)],
    revoked: &[(u8, DeviceAuthPublicKey)],
) -> DeviceSet {
    let mut set = listed(entries);
    for (number, key) in revoked {
        set.add(id(*number), *key).expect("free id");
        set.revoke(key).expect("listed");
    }
    set
}

/// `list` holding `count` entries against the cap, as a verifier reloads the
/// count it stored.
fn raised(list: &VerifiedDeviceList, count: usize) -> VerifiedDeviceList {
    list.with_held_entry_count(count)
        .expect("a count that raises")
}

/// The pair of the contact of the full-cap cases: a held list with the key
/// `anchor` under id 1 and the key `second` under id 5, version 10, raised to
/// `count`.
fn two_entry_list_raised_to(
    account: &Account,
    anchor: DeviceAuthPublicKey,
    second: DeviceAuthPublicKey,
    count: usize,
) -> VerifiedDeviceList {
    let held = account.first(10, &listed(&[(1, anchor), (5, second)]));
    assert_eq!(
        held.held_entry_count(),
        2,
        "a verified first list holds its entries"
    );
    raised(&held, count)
}

// C1: the cap decision of a join counts the freed entries.

#[test]
fn a_join_that_fits_only_without_the_freed_entries_takes_no_listed_key() {
    let account = Account::new();
    let (anchor, second, new_device, unknown) = (new_key(), new_key(), new_key(), new_key());
    let held = two_entry_list_raised_to(&account, anchor, second, MAX_DEVICE_ENTRIES);
    // Newer list: the second key revoked, one new listed key, one unknown
    // revoked key. The union is 4 entries, 4 + 1022 freed = 1026 > 1024.
    let newer = listed_and_revoked(
        &[(1, anchor), (7, new_device)],
        &[(5, second), (6, unknown)],
    );

    let joined = account.join_newer(&held, 11, &newer);

    assert_eq!(joined.devices().status(&new_device), None);
    assert_eq!(
        joined.devices().status(&second),
        Some(DeviceStatus::Revoked(id(5)))
    );
    assert_eq!(
        joined.devices().status(&unknown),
        Some(DeviceStatus::Revoked(id(6)))
    );
    assert_eq!(joined.devices().active(), vec![(id(1), anchor)]);
    assert_eq!(joined.held_entry_count(), MAX_DEVICE_ENTRIES);
}

#[test]
fn a_join_whose_entries_and_freed_entries_reach_the_cap_exactly_merges() {
    let account = Account::new();
    let (anchor, second, new_device) = (new_key(), new_key(), new_key());
    let held = two_entry_list_raised_to(&account, anchor, second, MAX_DEVICE_ENTRIES - 1);
    // Union 3 entries + 1021 freed = 1024: it fits.
    let newer = listed(&[(1, anchor), (5, second), (7, new_device)]);

    let joined = account.join_newer(&held, 11, &newer);

    assert_eq!(
        joined.devices().status(&new_device),
        Some(DeviceStatus::Active(id(7)))
    );
    assert_eq!(joined.held_entry_count(), MAX_DEVICE_ENTRIES);
}

#[test]
fn a_join_one_entry_past_the_cap_with_the_freed_entries_takes_no_listed_key() {
    let account = Account::new();
    let (anchor, second, new_device) = (new_key(), new_key(), new_key());
    let held = two_entry_list_raised_to(&account, anchor, second, MAX_DEVICE_ENTRIES);
    // Union 3 entries + 1022 freed = 1025: it falls back.
    let newer = listed(&[(1, anchor), (5, second), (7, new_device)]);

    let joined = account.join_newer(&held, 11, &newer);

    assert_eq!(joined.devices().status(&new_device), None);
    assert_eq!(
        joined.devices().status(&second),
        Some(DeviceStatus::Active(id(5)))
    );
    assert_eq!(joined.held_entry_count(), MAX_DEVICE_ENTRIES);
}

// C2: every site that builds a list from one it holds carries the count.

/// Ten listed devices under ids 1 to 10, their keys, and the list held at
/// version 5.
fn ten_devices(account: &Account) -> (VerifiedDeviceList, Vec<DeviceAuthPublicKey>) {
    let keys: Vec<DeviceAuthPublicKey> = (0..10).map(|_| new_key()).collect();
    let entries: Vec<(u8, DeviceAuthPublicKey)> = (1..=10).zip(keys.iter().copied()).collect();
    (account.first(5, &listed(&entries)), keys)
}

#[test]
fn the_held_count_survives_a_join_that_fits() {
    let account = Account::new();
    let (held, keys) = ten_devices(&account);
    let held = raised(&held, 15);
    let mut entries: Vec<(u8, DeviceAuthPublicKey)> = (1..=10).zip(keys.iter().copied()).collect();
    entries.extend((11..=16).map(|number| (number, new_key())));

    let joined = account.join_newer(&held, 6, &listed(&entries));

    assert_eq!(joined.devices().active().len(), 16);
    // 16 entries + 5 freed; a floor taken as the larger of the two would say 16.
    assert_eq!(joined.held_entry_count(), 21);
}

#[test]
fn the_held_count_survives_learn_from_stale() {
    let account = Account::new();
    let (held, keys) = ten_devices(&account);
    let held = raised(&held, 15);
    // A list below the held version that revokes two keys the held list lacks.
    let stale = listed_and_revoked(&[(1, keys[0])], &[(20, new_key()), (21, new_key())]);

    let StaleListOutcome::Learned(learned) = account.learn(&held, 4, &stale) else {
        panic!("a new tombstone is learned");
    };

    assert_eq!(learned.devices().revoked().len(), 2);
    assert_eq!(learned.version(), held.version());
    // 12 entries + 5 freed.
    assert_eq!(learned.held_entry_count(), 17);
}

#[test]
fn the_held_count_survives_with_trusted_revocations() {
    let account = Account::new();
    let (held, _) = ten_devices(&account);
    let held = raised(&held, 15);

    let after = held
        .with_trusted_revocations(&[(id(30), new_key())])
        .unwrap();

    // 11 entries + 5 freed.
    assert_eq!(after.held_entry_count(), 16);
}

#[test]
fn the_held_count_survives_restricted_to_allowed_pairs() {
    let account = Account::new();
    let (held, keys) = ten_devices(&account);
    let held = raised(&held, 15);
    let allowed: Vec<(DeviceId, DeviceAuthPublicKey)> = (1..=4)
        .zip(keys.iter().copied())
        .map(|(number, key)| (id(number), key))
        .collect();

    let after = held.restricted_to_allowed_pairs(&allowed, &[]).unwrap();

    assert_eq!(after.devices().active().len(), 4);
    // 4 entries + the 5 freed entries of the held list: the reload drops 6
    // entries, so the count falls by them, and the freed entries are carried.
    assert_eq!(after.held_entry_count(), 9);
}

// C3: the constructor only raises, and never past the cap.

#[test]
fn with_held_entry_count_refuses_a_count_above_the_cap_or_below_the_held_count() {
    let account = Account::new();
    let (held, _) = ten_devices(&account);

    // The held count is accepted and returns an equal value.
    assert_eq!(held.held_entry_count(), 10);
    assert_eq!(held.with_held_entry_count(10).unwrap(), held);
    // One below the held count.
    assert_eq!(
        held.with_held_entry_count(9),
        Err(RecordError::InvalidJoinState)
    );
    // The cap is accepted, one above is refused.
    assert_eq!(
        held.with_held_entry_count(MAX_DEVICE_ENTRIES)
            .unwrap()
            .held_entry_count(),
        MAX_DEVICE_ENTRIES
    );
    assert_eq!(
        held.with_held_entry_count(MAX_DEVICE_ENTRIES + 1),
        Err(RecordError::DeviceListFull)
    );
}

#[test]
fn with_held_entry_count_never_lowers_a_raised_count() {
    let account = Account::new();
    let (held, _) = ten_devices(&account);
    let raised_to_500 = raised(&held, 500);

    // Above the 10 entries, below the held 500: a lowering, refused.
    assert_eq!(
        raised_to_500.with_held_entry_count(499),
        Err(RecordError::InvalidJoinState)
    );
    assert_eq!(
        raised_to_500.with_held_entry_count(10),
        Err(RecordError::InvalidJoinState)
    );
    assert_eq!(raised_to_500.held_entry_count(), 500);
}

#[test]
fn after_a_raise_the_held_count_is_exactly_the_count_and_the_list_is_kept() {
    let account = Account::new();
    let (held, _) = ten_devices(&account);

    let after = held.with_held_entry_count(700).unwrap();

    assert_eq!(after.held_entry_count(), 700);
    assert_eq!(after.account_id(), held.account_id());
    assert_eq!(after.version(), held.version());
    assert_eq!(after.devices(), held.devices());
    // Raising again to a higher count is exact too.
    assert_eq!(
        after.with_held_entry_count(800).unwrap().held_entry_count(),
        800
    );
}

// C4: a list that never freed room counts exactly its entries.

#[test]
fn a_list_that_never_freed_room_holds_exactly_its_entries() {
    let account = Account::new();
    let (held, keys) = ten_devices(&account);
    assert_eq!(held.held_entry_count(), 10);

    let joined = account.join_newer(&held, 6, &listed(&[(1, keys[0]), (50, new_key())]));

    assert_eq!(joined.held_entry_count(), 11);
}

// C5: the freed entries stop at the cap.

/// The list of C5a: the two-entry list raised to the cap, then a stale list
/// that revokes three keys it lacks. Returns the list, the anchor key, the
/// second key and the three revoked keys.
fn full_count_after_a_stale_list(
    account: &Account,
) -> (
    VerifiedDeviceList,
    DeviceAuthPublicKey,
    DeviceAuthPublicKey,
    [DeviceAuthPublicKey; 3],
) {
    let (anchor, second) = (new_key(), new_key());
    let held = two_entry_list_raised_to(account, anchor, second, MAX_DEVICE_ENTRIES);
    let unknown = [new_key(), new_key(), new_key()];
    let stale = listed_and_revoked(
        &[(1, anchor), (5, second)],
        &[(20, unknown[0]), (21, unknown[1]), (22, unknown[2])],
    );
    let StaleListOutcome::Learned(learned) = account.learn(&held, 9, &stale) else {
        panic!("three new tombstones are learned");
    };
    (learned, anchor, second, unknown)
}

#[test]
fn the_held_entry_count_stops_at_the_cap() {
    let account = Account::new();

    let (learned, _, _, unknown) = full_count_after_a_stale_list(&account);

    for key in unknown {
        assert!(matches!(
            learned.devices().status(&key),
            Some(DeviceStatus::Revoked(_))
        ));
    }
    // 5 entries; the 1022 freed entries are clamped to the 1019 that fit.
    assert_eq!(learned.held_entry_count(), MAX_DEVICE_ENTRIES);
}

#[test]
fn at_a_full_held_count_a_list_that_adds_no_key_merges_as_today() {
    let account = Account::new();
    let (learned, anchor, second, _) = full_count_after_a_stale_list(&account);

    // Newer list: the same keys, the second under a lower free id. 5 entries
    // + 1019 freed = 1024: it fits, so the join takes the lower id.
    let merged = account.join_newer(&learned, 11, &listed(&[(1, anchor), (2, second)]));

    assert_eq!(
        merged.devices().status(&second),
        Some(DeviceStatus::Active(id(2)))
    );
    assert_eq!(merged.held_entry_count(), MAX_DEVICE_ENTRIES);
}

#[test]
fn at_a_full_held_count_a_list_that_adds_a_key_takes_the_fallback() {
    let account = Account::new();
    let (learned, anchor, second, _) = full_count_after_a_stale_list(&account);
    let new_device = new_key();

    // The same list plus one key: 6 entries + 1019 freed = 1025, over the cap.
    let merged = account.join_newer(
        &learned,
        11,
        &listed(&[(1, anchor), (2, second), (7, new_device)]),
    );

    assert_eq!(merged.devices().status(&new_device), None);
    assert_eq!(
        merged.devices().status(&second),
        Some(DeviceStatus::Active(id(5)))
    );
    assert_eq!(merged.held_entry_count(), MAX_DEVICE_ENTRIES);
}
