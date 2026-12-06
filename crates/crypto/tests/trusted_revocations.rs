// SPDX-License-Identifier: AGPL-3.0-only
//! `VerifiedDeviceList::with_trusted_revocations` and
//! `VerifiedDeviceList::restricted_to_allowed_pairs`: a verifier
//! applies the revocations its own profile stored (learned earlier through
//! `learn_from_stale`, both signatures verified then) to the list it holds, or
//! rebuilds the list from the device pairs it still allows, the pairs it pins
//! and those revocations. Real `XEdDSA` and ML-DSA-87 keys, real
//! device keys, real signatures; no doubles.
//!
//! Neither function checks a signature. Who may call them is held by the
//! clippy bans of `tools/guards/clippy-bans.toml` in every member, and by the
//! visibility of the SDK stored-contact path; this file calls each of them at
//! one reviewed site, [`apply_trusted`] and [`rebuild_restricted`].

// Integration tests are separate crates, so the `allow-*-in-tests` keys of
// `clippy.toml` do not reach their helper functions: a failed setup
// is a test failure, so panicking is the right behaviour here.
#![allow(clippy::unwrap_used, clippy::expect_used)]

mod support;

use pigeon_crypto::device::DeviceId;
use pigeon_crypto::device_auth::DeviceAuthPublicKey;
use pigeon_crypto::error::RecordError;
use pigeon_crypto::identity_records::device_list::reload::StoredCheckpoint;
use pigeon_crypto::identity_records::device_list::{DeviceSet, DeviceStatus, VerifiedDeviceList};
use pigeon_crypto::mothers::Account;
use pigeon_crypto::mothers::device_auth_public_key;
use pigeon_proto::identity_records::MAX_DEVICE_ENTRIES;
use support::{SEED_V1, listed};

/// A device id with the key it holds, held or lists, as the unsigned rebuilds take them.
type Pair = (DeviceId, DeviceAuthPublicKey);

/// The one call of `with_trusted_revocations` in this file: every test goes through it.
fn apply_trusted(
    list: &VerifiedDeviceList,
    revoked: &[Pair],
) -> Result<VerifiedDeviceList, RecordError> {
    #[expect(
        clippy::disallowed_methods,
        reason = "reviewed site: the one call of `with_trusted_revocations` in this test file, over a list the test signed and verified itself"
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
        reason = "reviewed site: the one call of `restricted_to_allowed_pairs` in this test file, over a list the test signed and verified itself"
    )]
    let applied =
        list.restricted_to_allowed_pairs(allowed, pinned, revoked, &newest_checkpoint(list));
    applied
}

/// The checkpoint of `list` with no stored `added_at`: every key takes the
/// one `list` gives it.
fn newest_checkpoint(list: &VerifiedDeviceList) -> StoredCheckpoint {
    let devices = list.devices();
    StoredCheckpoint::new(devices.floor(), devices.compacted_count(), &[]).unwrap()
}

fn alice() -> Account {
    Account::of(SEED_V1)
}

/// The signed list `devices` at `version`, verified as a contact would.
fn verified(account: &Account, version: u64, devices: &DeviceSet) -> VerifiedDeviceList {
    let signer = account.signer();
    let bytes = signer.device_list(version, devices, &[]).expect("signed");
    VerifiedDeviceList::verify(&bytes, signer.keys(), None).expect("verifies")
}

/// A newer signed list, joined to `held` the way a contact joins it.
fn join_newer(
    account: &Account,
    held: &VerifiedDeviceList,
    version: u64,
    devices: &DeviceSet,
) -> VerifiedDeviceList {
    let signer = account.signer();
    let bytes = signer.device_list(version, devices, &[]).expect("signed");
    VerifiedDeviceList::verify(&bytes, signer.keys(), Some(held)).expect("joins")
}

fn id(number: u8) -> DeviceId {
    DeviceId::new(number).expect("valid id")
}

#[test]
fn a_listed_key_becomes_revoked_and_keeps_its_id() {
    let (laptop, phone) = (device_auth_public_key(), device_auth_public_key());
    let held = verified(&alice(), 5, &listed(&[(1, laptop), (2, phone)]));

    // The stored set names the phone under another id: the held id wins.
    let after = apply_trusted(&held, &[(id(9), phone)]).unwrap();

    assert_eq!(
        after.devices().status(&phone),
        Some(DeviceStatus::Revoked(id(2)))
    );
    assert_eq!(after.active_device(id(2)), None);
    assert_eq!(
        after.devices().status(&laptop),
        Some(DeviceStatus::Active(id(1)))
    );
}

#[test]
fn a_revoked_key_stays_revoked_when_a_later_list_lists_it() {
    let account = alice();
    let (laptop, phone) = (device_auth_public_key(), device_auth_public_key());
    let held = verified(&account, 5, &listed(&[(1, laptop), (2, phone)]));
    let after = apply_trusted(&held, &[(id(2), phone)]).unwrap();

    // An owner device that never saw the revocation publishes a higher list
    // that still lists the phone.
    let joined = join_newer(&account, &after, 7, &listed(&[(1, laptop), (2, phone)]));

    assert_eq!(
        joined.devices().status(&phone),
        Some(DeviceStatus::Revoked(id(2)))
    );
}

#[test]
fn the_held_version_and_account_are_kept() {
    let held = verified(&alice(), 5, &listed(&[(1, device_auth_public_key())]));

    let after = apply_trusted(&held, &[(id(2), device_auth_public_key())]).unwrap();

    assert_eq!(after.version(), held.version());
    assert_eq!(after.account_id(), held.account_id());
}

#[test]
fn an_unknown_key_is_added_revoked_under_its_id_and_is_never_active() {
    let account = alice();
    let (laptop, unknown) = (device_auth_public_key(), device_auth_public_key());
    let held = verified(&account, 5, &listed(&[(1, laptop)]));

    let after = apply_trusted(&held, &[(id(3), unknown)]).unwrap();

    assert_eq!(
        after.devices().status(&unknown),
        Some(DeviceStatus::Revoked(id(3)))
    );
    assert_eq!(after.active_device(id(3)), None);
    // A later list that lists the key as a live device does not activate it.
    let joined = join_newer(&account, &after, 7, &listed(&[(1, laptop), (3, unknown)]));
    assert_eq!(
        joined.devices().status(&unknown),
        Some(DeviceStatus::Revoked(id(3)))
    );
    assert_eq!(joined.active_device(id(3)), None);
}

#[test]
fn an_empty_set_returns_an_equal_list() {
    let held = verified(
        &alice(),
        5,
        &listed(&[(1, device_auth_public_key()), (2, device_auth_public_key())]),
    );

    assert_eq!(apply_trusted(&held, &[]).unwrap(), held);
}

#[test]
fn applying_the_set_twice_changes_nothing() {
    let held = verified(
        &alice(),
        5,
        &listed(&[(1, device_auth_public_key()), (2, device_auth_public_key())]),
    );
    let listed_key = held.devices().active()[1].1;
    let revoked = [
        (id(2), listed_key),
        (id(4), device_auth_public_key()),
        (id(4), device_auth_public_key()),
    ];

    let once = apply_trusted(&held, &revoked).unwrap();
    let twice = apply_trusted(&once, &revoked).unwrap();

    assert_eq!(once, twice);
    assert_ne!(once, held);
}

#[test]
fn a_repeated_key_in_the_set_is_one_tombstone() {
    let held = verified(&alice(), 5, &listed(&[(1, device_auth_public_key())]));
    let unknown = device_auth_public_key();

    let after = apply_trusted(&held, &[(id(3), unknown), (id(3), unknown)]).unwrap();

    assert_eq!(after.devices().revoked(), vec![unknown]);
}

/// A held list of `MAX_DEVICE_ENTRIES` listed keys.
fn full_list(account: &Account) -> (VerifiedDeviceList, Vec<DeviceAuthPublicKey>) {
    let keys: Vec<DeviceAuthPublicKey> = (0..MAX_DEVICE_ENTRIES)
        .map(|_| device_auth_public_key())
        .collect();
    let mut set = DeviceSet::new();
    for (index, key) in keys.iter().enumerate() {
        // One id for all: the holder before is revoked first.
        if index > 0 {
            set.revoke(&keys[index - 1]).expect("listed");
        }
        set.add(id(1), *key).expect("room");
    }
    (verified(account, 5, &set), keys)
}

#[test]
fn an_unknown_key_past_the_cap_is_refused() {
    let account = alice();
    let (held, _) = full_list(&account);

    assert_eq!(
        apply_trusted(&held, &[(id(2), device_auth_public_key())]),
        Err(RecordError::DeviceListFull)
    );
}

#[test]
fn a_known_key_is_revoked_at_the_cap() {
    let account = alice();
    let (held, keys) = full_list(&account);
    let last = *keys.last().expect("keys");

    let after = apply_trusted(&held, &[(id(1), last)]).unwrap();

    assert_eq!(
        after.devices().status(&last),
        Some(DeviceStatus::Revoked(id(1)))
    );
    assert_eq!(after.devices().revoked().len(), MAX_DEVICE_ENTRIES);
}

// `restricted_to_allowed_pairs`.

/// Keys sorted ascending, as the list orders them.
fn sorted_keys(count: usize) -> Vec<DeviceAuthPublicKey> {
    let mut keys: Vec<DeviceAuthPublicKey> = (0..count).map(|_| device_auth_public_key()).collect();
    keys.sort_by_key(DeviceAuthPublicKey::serialize);
    keys
}

/// `count` fresh keys, each listed under id 9 and then revoked, as
/// `(id, key)` pairs of a stored revoked set.
fn revoked_pairs(count: usize) -> Vec<(DeviceId, DeviceAuthPublicKey)> {
    (0..count)
        .map(|_| (id(9), device_auth_public_key()))
        .collect()
}

#[test]
fn the_allowed_pairs_are_the_only_active_devices_and_every_other_listed_key_is_dropped() {
    let (laptop, phone, tablet, lost) = (
        device_auth_public_key(),
        device_auth_public_key(),
        device_auth_public_key(),
        device_auth_public_key(),
    );
    let mut devices = listed(&[(1, laptop), (2, phone), (3, tablet), (4, lost)]);
    devices.revoke(&lost).unwrap();
    let held = verified(&alice(), 5, &devices);

    let after = rebuild_restricted(&held, &[(id(1), laptop), (id(3), tablet)], &[], &[]).unwrap();

    assert_eq!(
        after.devices().active(),
        vec![(id(1), laptop), (id(3), tablet)]
    );
    assert_eq!(after.devices().status(&phone), None);
    // The list's own tombstone is kept by the fill.
    assert_eq!(
        after.devices().status(&lost),
        Some(DeviceStatus::Revoked(id(4)))
    );
}

#[test]
fn a_standby_key_of_the_list_can_be_allowed() {
    let keys = sorted_keys(2);
    let (standby, active) = (keys[0], keys[1]);
    let merged = listed(&[(1, standby)])
        .merge(&listed(&[(1, active)]))
        .unwrap();
    let held = verified(&alice(), 5, &merged);
    assert_eq!(
        held.devices().status(&standby),
        Some(DeviceStatus::Standby(id(1)))
    );

    let after = rebuild_restricted(&held, &[(id(1), standby)], &[], &[]).unwrap();

    assert_eq!(
        after.devices().status(&standby),
        Some(DeviceStatus::Active(id(1)))
    );
    assert_eq!(after.devices().status(&active), None);
}

#[test]
fn an_allowed_pair_not_listed_under_that_id_is_refused() {
    let (laptop, phone, revoked_by_list) = (
        device_auth_public_key(),
        device_auth_public_key(),
        device_auth_public_key(),
    );
    let mut devices = listed(&[(1, laptop), (2, phone), (3, revoked_by_list)]);
    devices.revoke(&revoked_by_list).unwrap();
    let held = verified(&alice(), 5, &devices);

    // A key the list never listed, under the id of a listed device.
    assert_eq!(
        rebuild_restricted(&held, &[(id(1), device_auth_public_key())], &[], &[]),
        Err(RecordError::UnknownDevice)
    );
    for refused in [
        // A key the list never listed.
        (id(5), device_auth_public_key()),
        // A listed key under another id.
        (id(3), phone),
        // A key the list revoked, under its own id.
        (id(3), revoked_by_list),
    ] {
        assert_eq!(
            rebuild_restricted(&held, &[(id(1), laptop), refused], &[], &[]),
            Err(RecordError::UnknownDevice)
        );
    }
}

#[test]
fn a_repeated_id_or_key_in_the_allowed_set_is_refused() {
    let (laptop, phone) = (device_auth_public_key(), device_auth_public_key());
    let held = verified(&alice(), 5, &listed(&[(1, laptop), (2, phone)]));

    assert_eq!(
        rebuild_restricted(&held, &[(id(1), laptop), (id(1), laptop)], &[], &[]),
        Err(RecordError::DeviceIdTaken(1))
    );
    assert_eq!(
        rebuild_restricted(&held, &[(id(1), laptop), (id(1), phone)], &[], &[]),
        Err(RecordError::DeviceIdTaken(1))
    );
    assert_eq!(
        rebuild_restricted(&held, &[(id(1), laptop), (id(2), laptop)], &[], &[]),
        Err(RecordError::DeviceKeyKnown)
    );
}

#[test]
fn the_stored_revoked_entries_are_kept_under_their_id_also_for_keys_the_list_lacks() {
    let account = alice();
    let (laptop, phone, unknown) = (
        device_auth_public_key(),
        device_auth_public_key(),
        device_auth_public_key(),
    );
    let held = verified(&account, 5, &listed(&[(1, laptop), (2, phone)]));

    let after = rebuild_restricted(
        &held,
        &[(id(1), laptop)],
        &[],
        &[(id(2), phone), (id(7), unknown)],
    )
    .unwrap();

    assert_eq!(
        after.devices().status(&phone),
        Some(DeviceStatus::Revoked(id(2)))
    );
    assert_eq!(
        after.devices().status(&unknown),
        Some(DeviceStatus::Revoked(id(7)))
    );
    assert_eq!(after.active_device(id(7)), None);
    // A later list that lists the keys as live devices does not activate them.
    let joined = join_newer(
        &account,
        &after,
        7,
        &listed(&[(1, laptop), (2, phone), (7, unknown)]),
    );
    assert_eq!(
        joined.devices().status(&unknown),
        Some(DeviceStatus::Revoked(id(7)))
    );
    assert_eq!(
        joined.devices().status(&phone),
        Some(DeviceStatus::Revoked(id(2)))
    );
}

#[test]
fn a_newest_tombstone_the_join_had_no_room_for_stays_revoked() {
    let account = alice();
    let (k1, k5, newest) = (
        device_auth_public_key(),
        device_auth_public_key(),
        device_auth_public_key(),
    );
    let old_revoked = revoked_pairs(MAX_DEVICE_ENTRIES - 2);
    // The joined list: K1 and K5 active, the rest revoked: at the cap.
    let mut joined_set = listed(&[(1, k1), (2, k5)]);
    let mut newest_set = listed(&[(1, k1)]);
    for (_, key) in &old_revoked {
        joined_set.add(id(9), *key).unwrap();
        joined_set.revoke(key).unwrap();
        newest_set.add(id(9), *key).unwrap();
        newest_set.revoke(key).unwrap();
    }
    // The newest list omits K5 and revokes a key the join has no room for.
    newest_set.add(id(8), newest).unwrap();
    newest_set.revoke(&newest).unwrap();
    let joined = verified(&account, 20, &joined_set);
    let after_join = join_newer(&account, &joined, 21, &newest_set);
    assert_eq!(after_join.devices().status(&newest), None, "setup: no room");

    // The reload starts from the verified bytes of the newest list.
    let newest_list = verified(&account, 21, &newest_set);
    let reloaded = rebuild_restricted(&newest_list, &[(id(1), k1)], &[], &old_revoked).unwrap();

    assert_eq!(
        reloaded.devices().status(&newest),
        Some(DeviceStatus::Revoked(id(8)))
    );
    assert_eq!(
        reloaded,
        apply_trusted(&newest_list, &old_revoked).unwrap(),
        "both reloads are equal"
    );
    // A fork list that lists the key live does not activate it.
    let forked = join_newer(&account, &reloaded, 22, &listed(&[(1, k1), (8, newest)]));
    assert_eq!(
        forked.devices().status(&newest),
        Some(DeviceStatus::Revoked(id(8)))
    );
    assert_eq!(forked.active_device(id(8)), None);
}

#[test]
fn the_fill_stops_at_the_cap_in_ascending_key_order() {
    let account = alice();
    let allowed_key = device_auth_public_key();
    let stored = revoked_pairs(MAX_DEVICE_ENTRIES - 3);
    let own = sorted_keys(2);
    let mut devices = listed(&[(1, allowed_key)]);
    for (_, key) in &stored {
        devices.add(id(9), *key).unwrap();
        devices.revoke(key).unwrap();
    }
    for key in &own {
        devices.add(id(9), *key).unwrap();
        devices.revoke(key).unwrap();
    }
    let held = verified(&account, 5, &devices);
    // One stored key the list lacks: the room left for the fill is one.
    let mut stored_set = stored;
    stored_set.push((id(7), device_auth_public_key()));

    let after = rebuild_restricted(&held, &[(id(1), allowed_key)], &[], &stored_set).unwrap();

    assert_eq!(
        after.devices().status(&own[0]),
        Some(DeviceStatus::Revoked(id(9))),
        "the smaller key is kept"
    );
    assert_eq!(
        after.devices().status(&own[1]),
        None,
        "the larger one is not"
    );
    assert_eq!(after.devices().active().len(), 1);
    assert_eq!(after.devices().revoked().len(), MAX_DEVICE_ENTRIES - 1);
}

#[test]
fn stored_entries_past_the_cap_are_refused_never_truncated() {
    let (laptop, phone) = (device_auth_public_key(), device_auth_public_key());
    let held = verified(&alice(), 5, &listed(&[(1, laptop), (2, phone)]));

    // One allowed pair and a full list of unknown stored revocations.
    assert_eq!(
        rebuild_restricted(
            &held,
            &[(id(1), laptop)],
            &[],
            &revoked_pairs(MAX_DEVICE_ENTRIES)
        ),
        Err(RecordError::DeviceListFull)
    );
    // At exactly the cap with the allowed pair, the result is the stored set.
    let at_the_cap = rebuild_restricted(
        &held,
        &[(id(1), laptop)],
        &[],
        &revoked_pairs(MAX_DEVICE_ENTRIES - 1),
    )
    .unwrap();
    assert_eq!(at_the_cap.devices().revoked().len(), MAX_DEVICE_ENTRIES - 1);
    assert_eq!(at_the_cap.devices().active(), vec![(id(1), laptop)]);
}

#[test]
fn the_version_and_account_of_the_list_are_kept() {
    let (laptop, phone) = (device_auth_public_key(), device_auth_public_key());
    let held = verified(&alice(), 5, &listed(&[(1, laptop), (2, phone)]));

    let after = rebuild_restricted(
        &held,
        &[(id(2), phone)],
        &[],
        &[(id(4), device_auth_public_key())],
    )
    .unwrap();

    assert_eq!(after.version(), held.version());
    assert_eq!(after.account_id(), held.account_id());
}

#[test]
fn allowing_every_active_pair_with_no_stored_set_returns_an_equal_list() {
    let held = verified(
        &alice(),
        5,
        &listed(&[(1, device_auth_public_key()), (2, device_auth_public_key())]),
    );

    let after = rebuild_restricted(&held, &held.devices().active(), &[], &[]).unwrap();

    assert_eq!(after, held);
}

// The pinned pairs of `restricted_to_allowed_pairs`.

/// One key has one state: a key named twice across the allowed, pinned and
/// stored revoked sets is refused, under one id or two (the key is the
/// identity).
#[test]
fn a_key_named_twice_across_the_allowed_pinned_and_revoked_sets_is_refused() {
    let (laptop, phone, lost) = (
        device_auth_public_key(),
        device_auth_public_key(),
        device_auth_public_key(),
    );
    let held = verified(&alice(), 5, &listed(&[(1, laptop), (2, phone)]));
    let allowed = [(id(1), laptop)];
    let cases: [(&str, &[Pair], &[Pair]); 9] = [
        (
            "an allowed key revoked under its id",
            &[],
            &[(id(1), laptop)],
        ),
        (
            "an allowed key revoked under another id",
            &[],
            &[(id(7), laptop)],
        ),
        (
            "a pin of an allowed key under its id",
            &[(id(1), laptop)],
            &[],
        ),
        (
            "a pin of an allowed key under another id",
            &[(id(5), laptop)],
            &[],
        ),
        (
            "a pin in the revoked set",
            &[(id(2), phone)],
            &[(id(2), phone)],
        ),
        (
            "a pin key twice under one id",
            &[(id(2), phone), (id(2), phone)],
            &[],
        ),
        (
            "a pin key under two ids",
            &[(id(2), phone), (id(3), phone)],
            &[],
        ),
        (
            "a revoked key twice under one id",
            &[],
            &[(id(4), lost), (id(4), lost)],
        ),
        (
            "a revoked key under two ids",
            &[],
            &[(id(4), lost), (id(6), lost)],
        ),
    ];
    for (case, pinned, revoked) in cases {
        assert_eq!(
            rebuild_restricted(&held, &allowed, pinned, revoked),
            Err(RecordError::DeviceKeyKnown),
            "{case}"
        );
    }
}

#[test]
fn a_pin_whose_key_the_newest_list_revokes_is_refused() {
    let (laptop, lost) = (device_auth_public_key(), device_auth_public_key());
    let mut devices = listed(&[(1, laptop), (4, lost)]);
    devices.revoke(&lost).unwrap();
    let held = verified(&alice(), 5, &devices);

    assert_eq!(
        rebuild_restricted(&held, &[(id(1), laptop)], &[(id(4), lost)], &[]),
        Err(RecordError::UnknownDevice)
    );
}

#[test]
fn allowed_pinned_and_revoked_entries_over_the_cap_are_refused() {
    let (laptop, phone) = (device_auth_public_key(), device_auth_public_key());
    let held = verified(&alice(), 5, &listed(&[(1, laptop), (2, phone)]));
    let pins = [(id(2), phone), (id(3), device_auth_public_key())];

    // One allowed pair, two pins and 1 022 stored revocations: 1 025.
    assert_eq!(
        rebuild_restricted(
            &held,
            &[(id(1), laptop)],
            &pins,
            &revoked_pairs(MAX_DEVICE_ENTRIES - 2)
        ),
        Err(RecordError::DeviceListFull)
    );
    // At exactly the cap, every pin is held.
    let at_the_cap = rebuild_restricted(
        &held,
        &[(id(1), laptop)],
        &pins,
        &revoked_pairs(MAX_DEVICE_ENTRIES - 3),
    )
    .unwrap();
    assert_eq!(at_the_cap.held_entry_count(), MAX_DEVICE_ENTRIES);
    assert_eq!(
        at_the_cap.devices().status(&phone),
        Some(DeviceStatus::Standby(id(2)))
    );
}

#[test]
fn an_allowed_pair_that_the_list_holds_pinned_is_refused() {
    let (laptop, phone) = (device_auth_public_key(), device_auth_public_key());
    let held = verified(&alice(), 5, &listed(&[(1, laptop), (2, phone)]));
    let reloaded = rebuild_restricted(&held, &[(id(1), laptop)], &[(id(2), phone)], &[]).unwrap();

    // A pin is lifted only by a newer list, never by a reload's allowed set.
    assert_eq!(
        rebuild_restricted(&reloaded, &[(id(1), laptop), (id(2), phone)], &[], &[]),
        Err(RecordError::UnknownDevice)
    );
}

#[test]
fn pins_may_share_an_id_with_each_other_and_with_an_allowed_pair() {
    let keys = sorted_keys(3);
    let (small, middle, large) = (keys[0], keys[1], keys[2]);
    let held = verified(&alice(), 5, &listed(&[(2, middle)]));

    let after = rebuild_restricted(
        &held,
        &[(id(2), middle)],
        &[(id(2), small), (id(2), large)],
        &[],
    )
    .unwrap();

    // The largest live key of id 2 is pinned: no key holds the id.
    assert_eq!(after.devices().active_key(id(2)), None);
    for key in [small, middle, large] {
        assert_eq!(
            after.devices().status(&key),
            Some(DeviceStatus::Standby(id(2)))
        );
    }
    assert_eq!(after.held_entry_count(), 3);
}
