// SPDX-License-Identifier: AGPL-3.0-only
//! The held entry count of `VerifiedDeviceList` (ADR 0011 section 2.6, merge
//! list, points 4, 5 and 6.3): a reload keeps every live entry it cannot list
//! as a pin, and a pin counts as an entry for every cap and room check, so a
//! reload frees no room under `MAX_DEVICE_ENTRIES` that the held state
//! refused (pins replace the freed count of the first held-count rule).
//!
//! Real `XEdDSA` and ML-DSA-87 keys, real device keys, real signatures
//! (`RecordSigner::device_list`); no doubles. Pins are made only through
//! `restricted_to_allowed_pairs`, the way a verifier reloads them: this file
//! calls it, and `with_trusted_revocations`, at one reviewed site each.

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

/// The id of the fresh pins: no listed device of these tests uses it.
const PIN_ID: u8 = 99;

/// A device id with the key it holds, as the unsigned rebuilds take them.
type Pair = (DeviceId, DeviceAuthPublicKey);

/// The one call of `with_trusted_revocations` in this file: every test goes through it.
fn apply_trusted(
    list: &VerifiedDeviceList,
    revoked: &[Pair],
) -> Result<VerifiedDeviceList, RecordError> {
    #[expect(
        clippy::disallowed_methods,
        reason = "reviewed site (PS-473): the one call of `with_trusted_revocations` in this test file, over a list the test signed and verified itself"
    )]
    let applied = list.with_trusted_revocations(revoked);
    applied
}

/// The one call of `restricted_to_allowed_pairs` in this file: every test goes through it.
fn rebuild_restricted(
    list: &VerifiedDeviceList,
    allowed: &[Pair],
    pinned: &[Pair],
    revoked: &[Pair],
) -> Result<VerifiedDeviceList, RecordError> {
    #[expect(
        clippy::disallowed_methods,
        reason = "reviewed site (PS-473): the one call of `restricted_to_allowed_pairs` in this test file, over a list the test signed and verified itself"
    )]
    let applied = list.restricted_to_allowed_pairs(allowed, pinned, revoked);
    applied
}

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

/// `count` fresh keys pinned under [`PIN_ID`].
fn pins(count: usize) -> Vec<(DeviceId, DeviceAuthPublicKey)> {
    (0..count).map(|_| (id(PIN_ID), new_key())).collect()
}

/// `list` reloaded with every active pair allowed and `pinned` pinned.
fn with_pins(
    list: &VerifiedDeviceList,
    pinned: &[(DeviceId, DeviceAuthPublicKey)],
) -> VerifiedDeviceList {
    rebuild_restricted(list, &list.devices().active(), pinned, &[]).expect("a reload that fits")
}

/// The contact of the full-cap cases: a held list with the key `anchor` under
/// id 1 and the key `second` under id 5, version 10, reloaded with fresh pins
/// until it holds `count` entries.
fn two_entry_list_pinned_to(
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
    let reloaded = with_pins(&held, &pins(count - 2));
    assert_eq!(reloaded.held_entry_count(), count, "the pins are entries");
    reloaded
}

// C1: the cap decision of a join counts the pins.

#[test]
fn a_join_that_fits_only_without_the_pinned_entries_takes_no_listed_key() {
    let account = Account::new();
    let (anchor, second, new_device, unknown) = (new_key(), new_key(), new_key(), new_key());
    let held = two_entry_list_pinned_to(&account, anchor, second, MAX_DEVICE_ENTRIES - 1);
    // Newer list: the second key revoked, one new listed key, one unknown
    // revoked key. The union is 1 023 + 2 = 1 025 entries; 4 without the pins.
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
    // The one entry of room takes the unknown tombstone.
    assert_eq!(
        joined.devices().status(&unknown),
        Some(DeviceStatus::Revoked(id(6)))
    );
    assert_eq!(joined.devices().active(), vec![(id(1), anchor)]);
    assert_eq!(joined.held_entry_count(), MAX_DEVICE_ENTRIES);
}

#[test]
fn a_join_whose_entries_with_the_pins_reach_the_cap_exactly_merges() {
    let account = Account::new();
    let (anchor, second, new_device) = (new_key(), new_key(), new_key());
    let held = two_entry_list_pinned_to(&account, anchor, second, MAX_DEVICE_ENTRIES - 1);
    // Union 1 023 + 1 = 1 024: it fits.
    let newer = listed(&[(1, anchor), (5, second), (7, new_device)]);

    let joined = account.join_newer(&held, 11, &newer);

    assert_eq!(
        joined.devices().status(&new_device),
        Some(DeviceStatus::Active(id(7)))
    );
    assert_eq!(joined.held_entry_count(), MAX_DEVICE_ENTRIES);
}

#[test]
fn a_join_one_entry_past_the_cap_with_the_pins_takes_no_listed_key() {
    let account = Account::new();
    let (anchor, second, new_device) = (new_key(), new_key(), new_key());
    let held = two_entry_list_pinned_to(&account, anchor, second, MAX_DEVICE_ENTRIES);
    // Union 1 024 + 1 = 1 025: it falls back.
    let newer = listed(&[(1, anchor), (5, second), (7, new_device)]);

    let joined = account.join_newer(&held, 11, &newer);

    assert_eq!(joined.devices().status(&new_device), None);
    assert_eq!(
        joined.devices().status(&second),
        Some(DeviceStatus::Active(id(5)))
    );
    assert_eq!(joined.held_entry_count(), MAX_DEVICE_ENTRIES);
}

// C2: every site that builds a list from one it holds keeps the pins.

/// Ten listed devices under ids 1 to 10, their keys, and the list held at
/// version 5, reloaded with five fresh pins.
fn ten_devices_and_five_pins(
    account: &Account,
) -> (
    VerifiedDeviceList,
    Vec<DeviceAuthPublicKey>,
    Vec<(DeviceId, DeviceAuthPublicKey)>,
) {
    let keys: Vec<DeviceAuthPublicKey> = (0..10).map(|_| new_key()).collect();
    let entries: Vec<(u8, DeviceAuthPublicKey)> = (1..=10).zip(keys.iter().copied()).collect();
    let pinned = pins(5);
    let held = with_pins(&account.first(5, &listed(&entries)), &pinned);
    (held, keys, pinned)
}

/// Asserts that every key of `pinned` is still a pin of `list`.
fn assert_pins_kept(list: &VerifiedDeviceList, pinned: &[(DeviceId, DeviceAuthPublicKey)]) {
    for (device_id, key) in pinned {
        assert_eq!(
            list.devices().status(key),
            Some(DeviceStatus::Standby(*device_id))
        );
    }
    assert_eq!(list.devices().active_key(id(PIN_ID)), None);
}

#[test]
fn the_pins_survive_a_join_that_fits() {
    let account = Account::new();
    let (held, keys, pinned) = ten_devices_and_five_pins(&account);
    let mut entries: Vec<(u8, DeviceAuthPublicKey)> = (1..=10).zip(keys.iter().copied()).collect();
    entries.extend((11..=16).map(|number| (number, new_key())));

    let joined = account.join_newer(&held, 6, &listed(&entries));

    assert_eq!(joined.devices().active().len(), 16);
    assert_pins_kept(&joined, &pinned);
    // 16 entries + 5 pins.
    assert_eq!(joined.held_entry_count(), 21);
}

#[test]
fn the_pins_survive_learn_from_stale() {
    let account = Account::new();
    let (held, keys, pinned) = ten_devices_and_five_pins(&account);
    // A list below the held version that revokes two keys the held list lacks.
    let stale = listed_and_revoked(&[(1, keys[0])], &[(20, new_key()), (21, new_key())]);

    let StaleListOutcome::Learned(learned) = account.learn(&held, 4, &stale) else {
        panic!("a new tombstone is learned");
    };

    assert_eq!(learned.devices().revoked().len(), 2);
    assert_eq!(learned.version(), held.version());
    assert_pins_kept(&learned, &pinned);
    // 12 entries + 5 pins.
    assert_eq!(learned.held_entry_count(), 17);
}

#[test]
fn the_pins_survive_with_trusted_revocations() {
    let account = Account::new();
    let (held, _, pinned) = ten_devices_and_five_pins(&account);

    let after = apply_trusted(&held, &[(id(30), new_key())]).unwrap();

    assert_pins_kept(&after, &pinned);
    // 11 entries + 5 pins.
    assert_eq!(after.held_entry_count(), 16);
}

#[test]
fn a_reload_holds_exactly_the_pairs_and_pins_it_is_given() {
    let account = Account::new();
    let (held, keys, pinned) = ten_devices_and_five_pins(&account);
    let allowed: Vec<(DeviceId, DeviceAuthPublicKey)> = (1..=4)
        .zip(keys.iter().copied())
        .map(|(number, key)| (id(number), key))
        .collect();

    let after = rebuild_restricted(&held, &allowed, &pinned, &[]).unwrap();

    assert_eq!(after.devices().active().len(), 4);
    assert_pins_kept(&after, &pinned);
    // 4 listed + 5 pins: the six dropped listed keys free their entries, the
    // pins are kept.
    assert_eq!(after.held_entry_count(), 9);
}

// C4: a list that never held a pin counts exactly its entries.

#[test]
fn a_list_that_never_held_a_pin_holds_exactly_its_entries() {
    let account = Account::new();
    let keys: Vec<DeviceAuthPublicKey> = (0..10).map(|_| new_key()).collect();
    let entries: Vec<(u8, DeviceAuthPublicKey)> = (1..=10).zip(keys.iter().copied()).collect();
    let held = account.first(5, &listed(&entries));
    assert_eq!(held.held_entry_count(), 10);

    let joined = account.join_newer(&held, 6, &listed(&[(1, keys[0]), (50, new_key())]));

    assert_eq!(joined.held_entry_count(), 11);
}

// C5: the pins take the room under the cap.

#[test]
fn a_stale_list_finds_no_room_that_the_pins_hold() {
    let account = Account::new();
    let (anchor, second) = (new_key(), new_key());
    let held = two_entry_list_pinned_to(&account, anchor, second, MAX_DEVICE_ENTRIES - 1);
    let mut unknown = [new_key(), new_key(), new_key()];
    unknown.sort_by_key(DeviceAuthPublicKey::serialize);
    let stale = listed_and_revoked(
        &[(1, anchor), (5, second)],
        &[(20, unknown[0]), (21, unknown[1]), (22, unknown[2])],
    );

    let StaleListOutcome::Learned(learned) = account.learn(&held, 9, &stale) else {
        panic!("one new tombstone is learned");
    };

    // One entry of room: the smallest unknown key only.
    assert_eq!(
        learned.devices().status(&unknown[0]),
        Some(DeviceStatus::Revoked(id(20)))
    );
    assert_eq!(learned.devices().status(&unknown[1]), None);
    assert_eq!(learned.devices().status(&unknown[2]), None);
    assert_eq!(learned.held_entry_count(), MAX_DEVICE_ENTRIES);
}

#[test]
fn at_a_full_count_a_list_that_adds_no_key_merges_as_today() {
    let account = Account::new();
    let (anchor, second) = (new_key(), new_key());
    let held = two_entry_list_pinned_to(&account, anchor, second, MAX_DEVICE_ENTRIES);

    // Newer list: the same keys, the second under a lower free id. 1 024
    // entries: it fits, so the join takes the lower id.
    let merged = account.join_newer(&held, 11, &listed(&[(1, anchor), (2, second)]));

    assert_eq!(
        merged.devices().status(&second),
        Some(DeviceStatus::Active(id(2)))
    );
    assert_eq!(merged.held_entry_count(), MAX_DEVICE_ENTRIES);
}

#[test]
fn at_a_full_count_a_list_that_adds_a_key_takes_the_fallback() {
    let account = Account::new();
    let (anchor, second) = (new_key(), new_key());
    let held = two_entry_list_pinned_to(&account, anchor, second, MAX_DEVICE_ENTRIES);
    let new_device = new_key();

    // The same list plus one key: 1 025 entries, over the cap.
    let merged = account.join_newer(
        &held,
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
