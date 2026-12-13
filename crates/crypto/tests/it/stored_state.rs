// SPDX-License-Identifier: AGPL-3.0-only
//! The stored reload types (ADR 0011 section 2.6.4 point 5; ADR 0025 section
//! 2.8.4): `StoredRevocations` and `StoredReloadState` are made from store
//! rows by `from_store` (which takes the store's charter) or by
//! `VerifiedDeviceList::reload_state`, so every value in the program is
//! canonical: ascending keys, no repeated key, the caps of a list, a
//! checkpoint that holds exactly the held keys, and one account. The rebuilds
//! take the types and refuse another account's. Real keys and real signatures.

// Integration tests are separate crates, so the `allow-*-in-tests` keys of
// `clippy.toml` do not reach their helper functions: a failed setup is a test
// failure, so panicking is the right behaviour here.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use pigeon_crypto::device::DeviceId;
use pigeon_crypto::device_auth::DeviceAuthPublicKey;
use pigeon_crypto::error::RecordError;
use pigeon_crypto::identity_records::device_list::reload::{StoredReloadState, StoredRevocations};
use pigeon_crypto::identity_records::device_list::{DeviceSet, VerifiedDeviceList};
use pigeon_crypto::mothers::{Account, device_auth_public_key};
use pigeon_store_charter::StoreCharter;

use crate::support::{self, SEED_V1, SEED_V2, StoredPair};

/// `count` distinct keys in ascending order, as a stored set holds them.
fn ascending(count: usize) -> Vec<DeviceAuthPublicKey> {
    let mut keys: Vec<DeviceAuthPublicKey> = (0..count).map(|_| device_auth_public_key()).collect();
    keys.sort_by_key(DeviceAuthPublicKey::serialize);
    keys
}

fn id(number: usize) -> DeviceId {
    DeviceId::new(u8::try_from(number).expect("small")).expect("valid id")
}

/// One pair per key, the ids 1, 2, ... in key order.
fn pairs(keys: &[DeviceAuthPublicKey]) -> Vec<StoredPair> {
    keys.iter()
        .enumerate()
        .map(|(index, key)| (id(index % 127 + 1), *key))
        .collect()
}

fn list_of(account: &Account, entries: &[(u8, DeviceAuthPublicKey)]) -> VerifiedDeviceList {
    let mut devices = DeviceSet::new();
    for (number, key) in entries {
        devices
            .add(DeviceId::new(*number).expect("valid id"), *key)
            .expect("free id");
    }
    let bytes = account
        .signer()
        .device_list_for_tests(1, &devices)
        .expect("signed");
    VerifiedDeviceList::verify(&bytes, account.keys(), None).expect("verifies")
}

/// The state of the account of `list` with the given sets and the `added_at`
/// `1` for each key of them, under `floor` and `count`.
fn state(
    list: &VerifiedDeviceList,
    (revoked, allowed, pinned): (Vec<StoredPair>, Vec<StoredPair>, Vec<StoredPair>),
    (floor, count): (u64, u32),
) -> Result<StoredReloadState, RecordError> {
    let added_at = revoked
        .iter()
        .chain(&allowed)
        .chain(&pinned)
        .map(|(_, key)| (*key, floor + 1))
        .collect();
    StoredReloadState::from_store(
        list.account_id(),
        revoked,
        Some((allowed, pinned)),
        floor,
        count,
        added_at,
        &StoreCharter::mint(),
    )
}

#[test]
fn both_rebuilds_refuse_the_stored_state_of_another_account() {
    let (alice, bob) = (Account::of(SEED_V1), Account::of(SEED_V2));
    let key = device_auth_public_key();
    let own = list_of(&alice, &[(1, key)]);
    let other = list_of(&bob, &[(1, device_auth_public_key())]);

    let revocations = support::stored_revocations(&other, &[]).unwrap();
    assert_eq!(
        own.with_trusted_revocations(&revocations),
        Err(RecordError::WrongAccount)
    );
    let foreign = support::stored_state(&other, &[], &[], &[]).unwrap();
    assert_eq!(
        own.restricted_to_allowed_pairs(&foreign),
        Err(RecordError::WrongAccount)
    );
    // Control: the same calls with the account's own state.
    let own_revocations = support::stored_revocations(&own, &[]).unwrap();
    assert!(own.with_trusted_revocations(&own_revocations).is_ok());
}

#[test]
fn the_state_of_a_list_that_is_not_the_newest_of_the_source_is_refused() {
    let (alice, bob) = (Account::of(SEED_V1), Account::of(SEED_V2));
    let joined = list_of(&alice, &[(1, device_auth_public_key())]);
    let other = list_of(&bob, &[(1, device_auth_public_key())]);
    assert_eq!(
        joined.reload_state(&other).err(),
        Some(RecordError::WrongAccount)
    );
}

#[test]
fn a_state_made_of_a_joined_list_is_carried_by_it_and_needs_no_guard_for_a_plain_list() {
    let alice = Account::of(SEED_V1);
    let key = device_auth_public_key();
    let joined = list_of(&alice, &[(1, key)]);
    let reloaded = joined.reload_state(&joined).expect("a state");
    assert!(reloaded.guard().is_none(), "the plain rebuild is enough");
    assert!(reloaded.is_carried_by(&joined));
    assert!(
        joined
            .with_trusted_revocations(reloaded.revocations())
            .expect("rebuilds")
            .admits_no_more_than(&joined)
    );
    assert_eq!(reloaded.account_id(), joined.account_id());
}

#[test]
fn a_set_that_is_not_in_ascending_key_order_or_repeats_a_key_is_refused() {
    let alice = Account::of(SEED_V1);
    let list = list_of(&alice, &[(1, device_auth_public_key())]);
    let keys = ascending(3);
    let mut descending = pairs(&keys);
    descending.reverse();
    let repeated = vec![(id(1), keys[0]), (id(2), keys[0])];

    for (name, set) in [("descending", descending), ("repeated", repeated)] {
        let expected = if name == "repeated" {
            RecordError::DeviceKeyKnown
        } else {
            RecordError::InvalidJoinState
        };
        assert_eq!(
            StoredRevocations::from_store(list.account_id(), set.clone(), &StoreCharter::mint())
                .err(),
            Some(expected),
            "revoked, {name}"
        );
        assert_eq!(
            state(&list, (vec![], set.clone(), vec![]), (0, 0)).err(),
            Some(expected),
            "allowed, {name}"
        );
        assert_eq!(
            state(&list, (vec![], vec![], set), (0, 0)).err(),
            Some(expected),
            "pinned, {name}"
        );
    }
}

#[test]
fn a_key_in_two_sets_or_an_id_under_two_allowed_keys_is_refused() {
    let alice = Account::of(SEED_V1);
    let list = list_of(&alice, &[(1, device_auth_public_key())]);
    let keys = ascending(2);
    let shared = vec![(id(1), keys[0])];

    assert_eq!(
        state(&list, (shared.clone(), shared.clone(), vec![]), (0, 0)).err(),
        Some(RecordError::DeviceKeyKnown),
        "revoked and allowed"
    );
    assert_eq!(
        state(&list, (vec![], shared.clone(), shared), (0, 0)).err(),
        Some(RecordError::DeviceKeyKnown),
        "allowed and pinned"
    );
    let one_id = vec![(id(1), keys[0]), (id(1), keys[1])];
    assert_eq!(
        state(&list, (vec![], one_id.clone(), vec![]), (0, 0)).err(),
        Some(RecordError::DeviceIdTaken(1)),
        "two allowed under one id"
    );
    assert!(
        state(&list, (vec![], vec![], one_id), (0, 0)).is_ok(),
        "control: pinned keys may share an id"
    );
}

#[test]
fn the_caps_of_a_list_hold_for_every_set_and_for_the_whole_state() {
    let alice = Account::of(SEED_V1);
    let list = list_of(&alice, &[(1, device_auth_public_key())]);
    let keys = ascending(1025);
    let charter = StoreCharter::mint();

    assert!(
        StoredRevocations::from_store(list.account_id(), pairs(&keys[..1024]), &charter).is_ok()
    );
    assert_eq!(
        StoredRevocations::from_store(list.account_id(), pairs(&keys), &charter).err(),
        Some(RecordError::DeviceListFull),
        "1025 revoked"
    );
    // The ids of the allowed pairs are one per id, so 127 fit and 128 do not.
    assert!(state(&list, (vec![], pairs(&keys[..127]), vec![]), (0, 0)).is_ok());
    assert_eq!(
        state(&list, (vec![], pairs(&keys[..128]), vec![]), (0, 0)).err(),
        Some(RecordError::DeviceListFull),
        "128 allowed"
    );
    assert_eq!(
        state(
            &list,
            (
                pairs(&keys[..512]),
                pairs(&keys[512..639]),
                pairs(&keys[639..1025])
            ),
            (0, 0)
        )
        .err(),
        Some(RecordError::DeviceListFull),
        "1025 in all"
    );
    assert!(
        state(
            &list,
            (
                pairs(&keys[..512]),
                pairs(&keys[512..639]),
                pairs(&keys[639..1024])
            ),
            (0, 0)
        )
        .is_ok(),
        "1024 in all"
    );
}

#[test]
fn a_checkpoint_that_does_not_hold_exactly_the_held_keys_is_refused() {
    let alice = Account::of(SEED_V1);
    let list = list_of(&alice, &[(1, device_auth_public_key())]);
    let keys = ascending(2);
    let (held, other) = (keys[0], keys[1]);
    let from_store = |floor, count, added_at: Vec<(DeviceAuthPublicKey, u64)>| {
        StoredReloadState::from_store(
            list.account_id(),
            vec![(id(1), held)],
            None,
            floor,
            count,
            added_at,
            &StoreCharter::mint(),
        )
    };
    assert!(from_store(0, 0, vec![(held, 1)]).is_ok(), "control");
    assert!(
        from_store(15, 1, vec![(held, 16)]).is_ok(),
        "control, floored"
    );
    for (name, result) in [
        ("floor without a count", from_store(15, 0, vec![(held, 16)])),
        ("count without a floor", from_store(0, 1, vec![(held, 16)])),
        ("a zero added_at", from_store(0, 0, vec![(held, 0)])),
        ("a held key without its added_at", from_store(0, 0, vec![])),
        (
            "an added_at of a key that is not held",
            from_store(0, 0, vec![(held, 1), (other, 1)]),
        ),
        (
            "a revoked key the floor covers",
            from_store(15, 1, vec![(held, 14)]),
        ),
    ] {
        assert_eq!(result.err(), Some(RecordError::InvalidJoinState), "{name}");
    }
    assert_eq!(
        from_store(0, 0, vec![(held, 1), (held, 2)]).err(),
        Some(RecordError::DeviceKeyKnown),
        "two entries for one key"
    );
}

#[test]
fn a_pinned_set_of_the_whole_cap_is_a_state_and_its_cap_is_judged_before_its_order() {
    let alice = Account::of(SEED_V1);
    let list = list_of(&alice, &[(1, device_auth_public_key())]);
    let keys = ascending(1025);

    assert!(state(&list, (vec![], vec![], pairs(&keys[..1024])), (0, 0)).is_ok());
    let mut descending = pairs(&keys);
    descending.reverse();
    assert_eq!(
        state(&list, (vec![], vec![], descending), (0, 0)).err(),
        Some(RecordError::DeviceListFull),
        "1025 pinned, in no order: the cap answers first"
    );
}

#[test]
fn the_checkpoint_of_a_state_reads_back_the_floor_the_count_and_the_added_at_it_was_given() {
    let alice = Account::of(SEED_V1);
    let list = list_of(&alice, &[(1, device_auth_public_key())]);
    let keys = ascending(2);
    let held = state(&list, (vec![(id(4), keys[0])], vec![], vec![]), (15, 3)).unwrap();

    let checkpoint = held.checkpoint();
    assert_eq!(checkpoint.floor(), 15);
    assert_eq!(checkpoint.compacted_count(), 3);
    assert_eq!(checkpoint.added_at(&keys[0]), Some(16));
    assert_eq!(checkpoint.added_at(&keys[1]), None);
}

/// The list of `alice` with one key revoked under id 4 and one listed under id 1.
fn list_with_a_revoked_key(
    account: &Account,
    revoked: DeviceAuthPublicKey,
) -> (VerifiedDeviceList, DeviceAuthPublicKey) {
    let listed = device_auth_public_key();
    let mut devices = DeviceSet::new();
    devices.add(id(4), revoked).expect("free id");
    devices.revoke(&revoked).expect("listed");
    devices.add(id(1), listed).expect("free id");
    let bytes = account
        .signer()
        .device_list_for_tests(1, &devices)
        .expect("signed");
    (
        VerifiedDeviceList::verify(&bytes, account.keys(), None).expect("verifies"),
        listed,
    )
}

#[test]
fn the_state_of_a_joined_list_holds_its_revoked_keys() {
    let alice = Account::of(SEED_V1);
    let revoked = device_auth_public_key();
    let (joined, _) = list_with_a_revoked_key(&alice, revoked);

    let reloaded = joined.reload_state(&joined).expect("a state");

    assert_eq!(reloaded.revocations().entries(), [(id(4), revoked)]);
}

#[test]
fn a_rebuild_is_carried_only_by_the_state_whose_account_floor_count_and_added_at_it_holds() {
    let (alice, bob) = (Account::of(SEED_V1), Account::of(SEED_V2));
    let key = ascending(1)[0];
    let list = list_of(&alice, &[(1, device_auth_public_key())]);
    let bobs = list_of(&bob, &[(1, device_auth_public_key())]);
    let revoked = |list: &VerifiedDeviceList, floor, count, added_at| {
        StoredReloadState::from_store(
            list.account_id(),
            vec![(id(4), key)],
            Some((vec![], vec![])),
            floor,
            count,
            vec![(key, added_at)],
            &StoreCharter::mint(),
        )
        .unwrap()
    };
    let held = revoked(&list, 15, 3, 16);
    let rebuilt = list.restricted_to_allowed_pairs(&held).expect("rebuilds");

    assert!(held.is_carried_by(&rebuilt), "control: the state it made");
    for (name, other) in [
        ("another account", revoked(&bobs, 15, 3, 16)),
        ("another floor", revoked(&list, 16, 3, 16)),
        ("another count", revoked(&list, 15, 4, 16)),
        ("another added_at", revoked(&list, 15, 3, 17)),
    ] {
        assert!(!other.is_carried_by(&rebuilt), "{name}");
    }
}
