// SPDX-License-Identifier: AGPL-3.0-only
//! `VerifiedDeviceList::with_trusted_revocations` (card PS-469) and
//! `VerifiedDeviceList::restricted_to_allowed_pairs` (card PS-1096): a verifier
//! applies the revocations its own profile stored (learned earlier through
//! `learn_from_stale`, both signatures verified then) to the list it holds, or
//! rebuilds the list from the device pairs it still allows, the pairs it pins
//! (card PS-1124) and those revocations. Real `XEdDSA` and ML-DSA-87 keys, real
//! device keys, real signatures; no doubles.
//!
//! Neither function checks a signature, so the last part of this file is the
//! guard on who may call them: product source outside the definitions names
//! them only in the allowed callers of [`GUARDED_NAMES`] (the SDK
//! stored-contact path, PS-464).

// Integration tests are separate crates, so the `allow-*-in-tests` keys of
// `clippy.toml` do not reach their helper functions (PS-111): a failed setup
// is a test failure, so panicking is the right behaviour here.
#![allow(clippy::unwrap_used, clippy::expect_used)]
// The scanner module is shared with `source_rules.rs`; this file uses only
// `code_only`.
#![allow(dead_code)]

#[path = "source_scan/mod.rs"]
mod source_scan;
mod support;

use std::fs;
use std::path::{Component, Path, PathBuf};

use pigeon_crypto::device::DeviceId;
use pigeon_crypto::device_auth::{DeviceAuthKey, DeviceAuthPublicKey};
use pigeon_crypto::error::RecordError;
use pigeon_crypto::identity_records::RecordSigner;
use pigeon_crypto::identity_records::device_list::{DeviceSet, DeviceStatus, VerifiedDeviceList};
use pigeon_crypto::seed::Seed;
use pigeon_proto::identity_records::MAX_DEVICE_ENTRIES;
use source_scan::code_only;
use support::SEED_V1;

/// The files outside `crates/crypto` that may name the unsigned functions: the
/// SDK stored-contact path (PS-464), whose module documentation says who writes
/// the sets and why reading them back is trusted. Paths are relative to the
/// repository root.
const ALLOWED_CALLERS: &[&str] = &["crates/sdk/src/contacts/revoked.rs"];

/// One function that applies a stored set with no signature check, and who
/// may name it.
struct GuardedName {
    /// The method name, as it appears in code.
    name: &'static str,
    /// The files of `pigeon-crypto` that define it (and its wrapper), relative
    /// to the repository root.
    definition_files: &'static [&'static str],
    /// The files outside `crates/crypto` that may call it.
    allowed_callers: &'static [&'static str],
    /// The test files that may name it: a closed list of exact files below
    /// [`TEST_CALLER_ROOTS`] (positive rule, SL-PS1096-REV round 2: the scan
    /// reads `tests/` and `benches/` like any other folder).
    test_callers: &'static [&'static str],
}

/// The functions under guard: a name needs the clippy ban of `crates/sdk`
/// as well (`clippy.toml`, PS-960 block), which covers only the SDK, so this
/// scan covers every crate and app (PS-1096 holder: no visibility can hold a
/// method that is `pub` across crates).
const GUARDED_NAMES: &[GuardedName] = &[
    GuardedName {
        name: "with_trusted_revocations",
        definition_files: &[
            "crates/crypto/src/identity_records/device_list.rs",
            "crates/crypto/src/identity_records/device_list/learn.rs",
        ],
        allowed_callers: ALLOWED_CALLERS,
        test_callers: &[
            "crates/crypto/tests/trusted_revocations.rs",
            "crates/crypto/tests/it/public_surface.rs",
            "crates/crypto/tests/held_entry_count.rs",
            "crates/crypto/tests/it/contact_reload_pins.rs",
            "crates/sdk/tests/clippy_controls/forbidden_trusted_revocations.rs",
            "crates/sdk/tests/ui/fail/verified_join_of_a_trusted_revocation_list.rs",
        ],
    },
    GuardedName {
        name: "restricted_to_allowed_pairs",
        definition_files: &["crates/crypto/src/identity_records/device_list/allowed.rs"],
        allowed_callers: ALLOWED_CALLERS,
        test_callers: &[
            "crates/crypto/tests/trusted_revocations.rs",
            "crates/crypto/tests/it/public_surface.rs",
            "crates/crypto/tests/held_entry_count.rs",
            "crates/crypto/tests/it/contact_reload_pins.rs",
            "crates/sdk/tests/clippy_controls/forbidden_trusted_revocations.rs",
        ],
    },
];

/// The only places a test caller may live: the tests of the crypto crate and
/// of the SDK. Never another crate, never a `src` folder.
const TEST_CALLER_ROOTS: &[&str] = &["crates/crypto/tests", "crates/sdk/tests"];

struct Account {
    seed: Seed,
}

impl Account {
    fn new() -> Self {
        Self {
            seed: Seed::from_provisioning(SEED_V1).expect("canonical test seed"),
        }
    }

    /// The signed list `devices` at `version`, verified as a contact would.
    fn verified(&self, version: u64, devices: &DeviceSet) -> VerifiedDeviceList {
        let identity = self.seed.identity().expect("identity");
        let identity_pq = self.seed.identity_pq().expect("pq identity");
        let signer = RecordSigner::new(&identity, &identity_pq).expect("signer");
        let bytes = signer.device_list(version, devices).expect("signed");
        VerifiedDeviceList::verify(&bytes, signer.keys(), None).expect("verifies")
    }

    /// A newer signed list, joined to `held` the way a contact joins it.
    fn join_newer(
        &self,
        held: &VerifiedDeviceList,
        version: u64,
        devices: &DeviceSet,
    ) -> VerifiedDeviceList {
        let identity = self.seed.identity().expect("identity");
        let identity_pq = self.seed.identity_pq().expect("pq identity");
        let signer = RecordSigner::new(&identity, &identity_pq).expect("signer");
        let bytes = signer.device_list(version, devices).expect("signed");
        VerifiedDeviceList::verify(&bytes, signer.keys(), Some(held)).expect("joins")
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

#[test]
fn a_listed_key_becomes_revoked_and_keeps_its_id() {
    let (laptop, phone) = (new_key(), new_key());
    let held = Account::new().verified(5, &listed(&[(1, laptop), (2, phone)]));

    // The stored set names the phone under another id: the held id wins.
    let after = held.with_trusted_revocations(&[(id(9), phone)]).unwrap();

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
    let account = Account::new();
    let (laptop, phone) = (new_key(), new_key());
    let held = account.verified(5, &listed(&[(1, laptop), (2, phone)]));
    let after = held.with_trusted_revocations(&[(id(2), phone)]).unwrap();

    // An owner device that never saw the revocation publishes a higher list
    // that still lists the phone.
    let joined = account.join_newer(&after, 7, &listed(&[(1, laptop), (2, phone)]));

    assert_eq!(
        joined.devices().status(&phone),
        Some(DeviceStatus::Revoked(id(2)))
    );
}

#[test]
fn the_held_version_and_account_are_kept() {
    let held = Account::new().verified(5, &listed(&[(1, new_key())]));

    let after = held
        .with_trusted_revocations(&[(id(2), new_key())])
        .unwrap();

    assert_eq!(after.version(), held.version());
    assert_eq!(after.account_id(), held.account_id());
}

#[test]
fn an_unknown_key_is_added_revoked_under_its_id_and_is_never_active() {
    let account = Account::new();
    let (laptop, unknown) = (new_key(), new_key());
    let held = account.verified(5, &listed(&[(1, laptop)]));

    let after = held.with_trusted_revocations(&[(id(3), unknown)]).unwrap();

    assert_eq!(
        after.devices().status(&unknown),
        Some(DeviceStatus::Revoked(id(3)))
    );
    assert_eq!(after.active_device(id(3)), None);
    // A later list that lists the key as a live device does not activate it.
    let joined = account.join_newer(&after, 7, &listed(&[(1, laptop), (3, unknown)]));
    assert_eq!(
        joined.devices().status(&unknown),
        Some(DeviceStatus::Revoked(id(3)))
    );
    assert_eq!(joined.active_device(id(3)), None);
}

#[test]
fn an_empty_set_returns_an_equal_list() {
    let held = Account::new().verified(5, &listed(&[(1, new_key()), (2, new_key())]));

    assert_eq!(held.with_trusted_revocations(&[]).unwrap(), held);
}

#[test]
fn applying_the_set_twice_changes_nothing() {
    let held = Account::new().verified(5, &listed(&[(1, new_key()), (2, new_key())]));
    let listed_key = held.devices().active()[1].1;
    let revoked = [(id(2), listed_key), (id(4), new_key()), (id(4), new_key())];

    let once = held.with_trusted_revocations(&revoked).unwrap();
    let twice = once.with_trusted_revocations(&revoked).unwrap();

    assert_eq!(once, twice);
    assert_ne!(once, held);
}

#[test]
fn a_repeated_key_in_the_set_is_one_tombstone() {
    let held = Account::new().verified(5, &listed(&[(1, new_key())]));
    let unknown = new_key();

    let after = held
        .with_trusted_revocations(&[(id(3), unknown), (id(3), unknown)])
        .unwrap();

    assert_eq!(after.devices().revoked(), vec![unknown]);
}

/// A held list of `MAX_DEVICE_ENTRIES` listed keys.
fn full_list(account: &Account) -> (VerifiedDeviceList, Vec<DeviceAuthPublicKey>) {
    let keys: Vec<DeviceAuthPublicKey> = (0..MAX_DEVICE_ENTRIES).map(|_| new_key()).collect();
    let mut set = DeviceSet::new();
    for (index, key) in keys.iter().enumerate() {
        // One id for all: the holder before is revoked first.
        if index > 0 {
            set.revoke(&keys[index - 1]).expect("listed");
        }
        set.add(id(1), *key).expect("room");
    }
    (account.verified(5, &set), keys)
}

#[test]
fn an_unknown_key_past_the_cap_is_refused() {
    let account = Account::new();
    let (held, _) = full_list(&account);

    assert_eq!(
        held.with_trusted_revocations(&[(id(2), new_key())]),
        Err(RecordError::DeviceListFull)
    );
}

#[test]
fn a_known_key_is_revoked_at_the_cap() {
    let account = Account::new();
    let (held, keys) = full_list(&account);
    let last = *keys.last().expect("keys");

    let after = held.with_trusted_revocations(&[(id(1), last)]).unwrap();

    assert_eq!(
        after.devices().status(&last),
        Some(DeviceStatus::Revoked(id(1)))
    );
    assert_eq!(after.devices().revoked().len(), MAX_DEVICE_ENTRIES);
}

// `restricted_to_allowed_pairs` (PS-1096).

/// Keys sorted ascending, as the list orders them.
fn sorted_keys(count: usize) -> Vec<DeviceAuthPublicKey> {
    let mut keys: Vec<DeviceAuthPublicKey> = (0..count).map(|_| new_key()).collect();
    keys.sort_by_key(DeviceAuthPublicKey::serialize);
    keys
}

/// `count` fresh keys, each listed under id 9 and then revoked, as
/// `(id, key)` pairs of a stored revoked set.
fn revoked_pairs(count: usize) -> Vec<(DeviceId, DeviceAuthPublicKey)> {
    (0..count).map(|_| (id(9), new_key())).collect()
}

#[test]
fn the_allowed_pairs_are_the_only_active_devices_and_every_other_listed_key_is_dropped() {
    let (laptop, phone, tablet, lost) = (new_key(), new_key(), new_key(), new_key());
    let mut devices = listed(&[(1, laptop), (2, phone), (3, tablet), (4, lost)]);
    devices.revoke(&lost).unwrap();
    let held = Account::new().verified(5, &devices);

    let after = held
        .restricted_to_allowed_pairs(&[(id(1), laptop), (id(3), tablet)], &[], &[])
        .unwrap();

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
    let held = Account::new().verified(5, &merged);
    assert_eq!(
        held.devices().status(&standby),
        Some(DeviceStatus::Standby(id(1)))
    );

    let after = held
        .restricted_to_allowed_pairs(&[(id(1), standby)], &[], &[])
        .unwrap();

    assert_eq!(
        after.devices().status(&standby),
        Some(DeviceStatus::Active(id(1)))
    );
    assert_eq!(after.devices().status(&active), None);
}

#[test]
fn an_allowed_pair_not_listed_under_that_id_is_refused() {
    let (laptop, phone, revoked_by_list) = (new_key(), new_key(), new_key());
    let mut devices = listed(&[(1, laptop), (2, phone), (3, revoked_by_list)]);
    devices.revoke(&revoked_by_list).unwrap();
    let held = Account::new().verified(5, &devices);

    // A key the list never listed, under the id of a listed device.
    assert_eq!(
        held.restricted_to_allowed_pairs(&[(id(1), new_key())], &[], &[]),
        Err(RecordError::UnknownDevice)
    );
    for refused in [
        // A key the list never listed.
        (id(5), new_key()),
        // A listed key under another id.
        (id(3), phone),
        // A key the list revoked, under its own id.
        (id(3), revoked_by_list),
    ] {
        assert_eq!(
            held.restricted_to_allowed_pairs(&[(id(1), laptop), refused], &[], &[]),
            Err(RecordError::UnknownDevice)
        );
    }
}

#[test]
fn a_repeated_id_or_key_in_the_allowed_set_is_refused() {
    let (laptop, phone) = (new_key(), new_key());
    let held = Account::new().verified(5, &listed(&[(1, laptop), (2, phone)]));

    assert_eq!(
        held.restricted_to_allowed_pairs(&[(id(1), laptop), (id(1), laptop)], &[], &[]),
        Err(RecordError::DeviceIdTaken(1))
    );
    assert_eq!(
        held.restricted_to_allowed_pairs(&[(id(1), laptop), (id(1), phone)], &[], &[]),
        Err(RecordError::DeviceIdTaken(1))
    );
    assert_eq!(
        held.restricted_to_allowed_pairs(&[(id(1), laptop), (id(2), laptop)], &[], &[]),
        Err(RecordError::DeviceKeyKnown)
    );
}

#[test]
fn an_allowed_key_in_the_revoked_entries_is_refused() {
    let (laptop, phone) = (new_key(), new_key());
    let held = Account::new().verified(5, &listed(&[(1, laptop), (2, phone)]));

    // Under its own id and under another one: the key is the identity.
    for revoked_as in [id(1), id(7)] {
        assert_eq!(
            held.restricted_to_allowed_pairs(&[(id(1), laptop)], &[], &[(revoked_as, laptop)]),
            Err(RecordError::DeviceKeyKnown)
        );
    }
}

#[test]
fn the_stored_revoked_entries_are_kept_under_their_id_also_for_keys_the_list_lacks() {
    let account = Account::new();
    let (laptop, phone, unknown) = (new_key(), new_key(), new_key());
    let held = account.verified(5, &listed(&[(1, laptop), (2, phone)]));

    let after = held
        .restricted_to_allowed_pairs(&[(id(1), laptop)], &[], &[(id(2), phone), (id(7), unknown)])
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
    let joined = account.join_newer(&after, 7, &listed(&[(1, laptop), (2, phone), (7, unknown)]));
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
    let account = Account::new();
    let (k1, k5, newest) = (new_key(), new_key(), new_key());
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
    let joined = account.verified(20, &joined_set);
    let after_join = account.join_newer(&joined, 21, &newest_set);
    assert_eq!(after_join.devices().status(&newest), None, "setup: no room");

    // The reload starts from the verified bytes of the newest list.
    let newest_list = account.verified(21, &newest_set);
    let reloaded = newest_list
        .restricted_to_allowed_pairs(&[(id(1), k1)], &[], &old_revoked)
        .unwrap();

    assert_eq!(
        reloaded.devices().status(&newest),
        Some(DeviceStatus::Revoked(id(8)))
    );
    assert_eq!(
        reloaded,
        newest_list.with_trusted_revocations(&old_revoked).unwrap(),
        "both reloads are equal"
    );
    // A fork list that lists the key live does not activate it.
    let forked = account.join_newer(&reloaded, 22, &listed(&[(1, k1), (8, newest)]));
    assert_eq!(
        forked.devices().status(&newest),
        Some(DeviceStatus::Revoked(id(8)))
    );
    assert_eq!(forked.active_device(id(8)), None);
}

#[test]
fn the_fill_stops_at_the_cap_in_ascending_key_order() {
    let account = Account::new();
    let allowed_key = new_key();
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
    let held = account.verified(5, &devices);
    // One stored key the list lacks: the room left for the fill is one.
    let mut stored_set = stored;
    stored_set.push((id(7), new_key()));

    let after = held
        .restricted_to_allowed_pairs(&[(id(1), allowed_key)], &[], &stored_set)
        .unwrap();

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
    let (laptop, phone) = (new_key(), new_key());
    let held = Account::new().verified(5, &listed(&[(1, laptop), (2, phone)]));

    // One allowed pair and a full list of unknown stored revocations.
    assert_eq!(
        held.restricted_to_allowed_pairs(
            &[(id(1), laptop)],
            &[],
            &revoked_pairs(MAX_DEVICE_ENTRIES)
        ),
        Err(RecordError::DeviceListFull)
    );
    // At exactly the cap with the allowed pair, the result is the stored set.
    let at_the_cap = held
        .restricted_to_allowed_pairs(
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
    let (laptop, phone) = (new_key(), new_key());
    let held = Account::new().verified(5, &listed(&[(1, laptop), (2, phone)]));

    let after = held
        .restricted_to_allowed_pairs(&[(id(2), phone)], &[], &[(id(4), new_key())])
        .unwrap();

    assert_eq!(after.version(), held.version());
    assert_eq!(after.account_id(), held.account_id());
}

#[test]
fn allowing_every_active_pair_with_no_stored_set_returns_an_equal_list() {
    let held = Account::new().verified(5, &listed(&[(1, new_key()), (2, new_key())]));

    let after = held
        .restricted_to_allowed_pairs(&held.devices().active(), &[], &[])
        .unwrap();

    assert_eq!(after, held);
}

// The pinned pairs of `restricted_to_allowed_pairs` (PS-1124).

#[test]
fn a_pin_that_repeats_an_allowed_key_is_refused() {
    let (laptop, phone) = (new_key(), new_key());
    let held = Account::new().verified(5, &listed(&[(1, laptop), (2, phone)]));

    // Under the allowed id and under another one: the key is the identity.
    for pinned_as in [id(1), id(5)] {
        assert_eq!(
            held.restricted_to_allowed_pairs(&[(id(1), laptop)], &[(pinned_as, laptop)], &[]),
            Err(RecordError::DeviceKeyKnown)
        );
    }
}

#[test]
fn a_pin_in_the_stored_revoked_set_is_refused() {
    let (laptop, phone) = (new_key(), new_key());
    let held = Account::new().verified(5, &listed(&[(1, laptop), (2, phone)]));

    assert_eq!(
        held.restricted_to_allowed_pairs(&[(id(1), laptop)], &[(id(2), phone)], &[(id(2), phone)]),
        Err(RecordError::DeviceKeyKnown)
    );
}

#[test]
fn a_repeated_pin_key_is_refused() {
    let (laptop, phone) = (new_key(), new_key());
    let held = Account::new().verified(5, &listed(&[(1, laptop), (2, phone)]));

    for second_id in [id(2), id(3)] {
        assert_eq!(
            held.restricted_to_allowed_pairs(
                &[(id(1), laptop)],
                &[(id(2), phone), (second_id, phone)],
                &[]
            ),
            Err(RecordError::DeviceKeyKnown)
        );
    }
}

#[test]
fn a_repeated_key_in_the_stored_revoked_set_is_refused() {
    let (laptop, lost) = (new_key(), new_key());
    let held = Account::new().verified(5, &listed(&[(1, laptop)]));

    // One key has one state: a stored set that names a key twice is refused,
    // under one id or two.
    for second_id in [id(4), id(6)] {
        assert_eq!(
            held.restricted_to_allowed_pairs(
                &[(id(1), laptop)],
                &[],
                &[(id(4), lost), (second_id, lost)]
            ),
            Err(RecordError::DeviceKeyKnown)
        );
    }
}

#[test]
fn a_pin_whose_key_the_newest_list_revokes_is_refused() {
    let (laptop, lost) = (new_key(), new_key());
    let mut devices = listed(&[(1, laptop), (4, lost)]);
    devices.revoke(&lost).unwrap();
    let held = Account::new().verified(5, &devices);

    assert_eq!(
        held.restricted_to_allowed_pairs(&[(id(1), laptop)], &[(id(4), lost)], &[]),
        Err(RecordError::UnknownDevice)
    );
}

#[test]
fn allowed_pinned_and_revoked_entries_over_the_cap_are_refused() {
    let (laptop, phone) = (new_key(), new_key());
    let held = Account::new().verified(5, &listed(&[(1, laptop), (2, phone)]));
    let pins = [(id(2), phone), (id(3), new_key())];

    // One allowed pair, two pins and 1 022 stored revocations: 1 025.
    assert_eq!(
        held.restricted_to_allowed_pairs(
            &[(id(1), laptop)],
            &pins,
            &revoked_pairs(MAX_DEVICE_ENTRIES - 2)
        ),
        Err(RecordError::DeviceListFull)
    );
    // At exactly the cap, every pin is held.
    let at_the_cap = held
        .restricted_to_allowed_pairs(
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
    let (laptop, phone) = (new_key(), new_key());
    let held = Account::new().verified(5, &listed(&[(1, laptop), (2, phone)]));
    let reloaded = held
        .restricted_to_allowed_pairs(&[(id(1), laptop)], &[(id(2), phone)], &[])
        .unwrap();

    // A pin is lifted only by a newer list, never by a reload's allowed set.
    assert_eq!(
        reloaded.restricted_to_allowed_pairs(&[(id(1), laptop), (id(2), phone)], &[], &[]),
        Err(RecordError::UnknownDevice)
    );
}

#[test]
fn pins_may_share_an_id_with_each_other_and_with_an_allowed_pair() {
    let keys = sorted_keys(3);
    let (small, middle, large) = (keys[0], keys[1], keys[2]);
    let held = Account::new().verified(5, &listed(&[(2, middle)]));

    let after = held
        .restricted_to_allowed_pairs(&[(id(2), middle)], &[(id(2), small), (id(2), large)], &[])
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

// The caller guard.

/// The lines of `source` that name `guarded` in code (comments and literals
/// blanked), as 1-based line numbers.
fn naming_lines(source: &str, guarded: &GuardedName) -> Vec<usize> {
    code_only(source)
        .lines()
        .enumerate()
        .filter(|(_, line)| line.contains(guarded.name))
        .map(|(index, _)| index + 1)
        .collect()
}

/// Whether a path (relative to the repository root) is a build or dependency
/// folder of a crate: `target` or `node_modules` as a direct child of
/// `<crates|apps>/<crate>/`. Deeper, such a name is an ordinary module folder
/// (`linking_bundle/target.rs` shows the name is natural) and is scanned.
fn is_crate_level_build_folder(relative: &Path) -> bool {
    let parts: Vec<&std::ffi::OsStr> = relative
        .components()
        .filter_map(|component| match component {
            Component::Normal(name) => Some(name),
            _ => None,
        })
        .collect();
    matches!(parts.as_slice(), [top, _crate, name]
        if (*top == "crates" || *top == "apps") && (*name == "target" || *name == "node_modules"))
}

/// Every `.rs` file below `dir`, relative to `root`, under the names the file
/// system lists (so a spelling that a case-folding file system also resolves
/// is no way around the scan). Only the build output and dependencies of a
/// crate are skipped: `tests/`, `benches/` and every nested folder are read
/// (positive rule: the exceptions are the exact files of [`GUARDED_NAMES`]).
fn rust_sources(root: &Path, dir: &Path, found: &mut Vec<PathBuf>) {
    for entry in fs::read_dir(dir).expect("directory") {
        let path = entry.expect("entry").path();
        let relative = path.strip_prefix(root).expect("below the root");
        if path.is_dir() {
            if !is_crate_level_build_folder(relative) {
                rust_sources(root, &path, found);
            }
        } else if path.extension().is_some_and(|extension| extension == "rs") {
            found.push(relative.to_path_buf());
        }
    }
}

/// Every `.rs` file of `crates/` and `apps/` below `root`, as
/// [`rust_sources`] lists them.
fn walked_sources(root: &Path) -> Vec<PathBuf> {
    let mut files = Vec::new();
    for product_dir in ["crates", "apps"] {
        rust_sources(root, &root.join(product_dir), &mut files);
    }
    files
}

/// The only place allowed callers may live (PS-464: the SDK stored-contact
/// path). Never node, net, core, cli, sdk-node or client.
const ALLOWED_CALLER_ROOT: &str = "crates/sdk/src";

/// Why `entries` is not a valid list of callers, or `Ok`: each entry must be
/// an exact `.rs` file below one of `roots` (no directory, no glob, no `..`)
/// that the walk lists under exactly that spelling (`walked`).
fn validate_callers(entries: &[&str], roots: &[&str], walked: &[PathBuf]) -> Result<(), String> {
    for entry in entries {
        let path = Path::new(entry);
        let plain = path
            .components()
            .all(|component| matches!(component, Component::Normal(_)));
        let glob = entry.contains(['*', '?', '[', ']', '{', '}']);
        if !plain || glob || !roots.iter().any(|root| path.starts_with(root)) {
            return Err(format!("{entry}: not an exact file below {roots:?}"));
        }
        let listed = walked.iter().any(|file| file == path);
        if path.extension().is_none_or(|extension| extension != "rs") || !listed {
            return Err(format!("{entry}: not an existing .rs file"));
        }
    }
    Ok(())
}

/// Why the allowed callers of `entries` are not valid, or `Ok`.
fn validate_allowed_callers(entries: &[&str], walked: &[PathBuf]) -> Result<(), String> {
    validate_callers(entries, &[ALLOWED_CALLER_ROOT], walked)
}

/// Why the test callers of `guarded` are not valid, or `Ok`: every entry must
/// be a valid caller below [`TEST_CALLER_ROOTS`] and must name the function in
/// code, so a stale entry cannot keep a door open.
fn validate_test_callers(
    guarded: &GuardedName,
    entries: &[&str],
    walked: &[PathBuf],
    root: &Path,
) -> Result<(), String> {
    validate_callers(entries, TEST_CALLER_ROOTS, walked)?;
    for entry in entries {
        let source =
            fs::read_to_string(root.join(entry)).map_err(|error| format!("{entry}: {error}"))?;
        if naming_lines(&source, guarded).is_empty() {
            return Err(format!("{entry}: names no `{}`", guarded.name));
        }
    }
    Ok(())
}

fn repository_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../..")
        .canonicalize()
        .expect("repository root")
}

/// Where source below `root` (product, tests and benches alike) names a
/// guarded function outside its definition files, allowed callers and test
/// callers, as `path:line (name)`.
fn offenders(root: &Path) -> Vec<String> {
    let mut found = Vec::new();
    for relative in walked_sources(root) {
        let source = fs::read_to_string(root.join(&relative)).expect("readable source");
        for guarded in GUARDED_NAMES {
            let named = |list: &[&str]| list.iter().any(|entry| relative == Path::new(entry));
            if named(guarded.definition_files)
                || named(guarded.allowed_callers)
                || named(guarded.test_callers)
            {
                continue;
            }
            found.extend(
                naming_lines(&source, guarded)
                    .into_iter()
                    .map(|line| format!("{}:{line} ({})", relative.display(), guarded.name)),
            );
        }
    }
    found
}

#[test]
fn only_the_listed_files_name_the_unsigned_functions() {
    let root = repository_root();
    let files = walked_sources(&root);
    assert!(files.len() > 100, "the scan must see the workspace");
    assert!(
        files
            .iter()
            .any(|file| file.starts_with("crates/crypto/tests")),
        "the scan must read the tests folders"
    );

    let found = offenders(&root);

    assert!(found.is_empty(), "unsigned sets used by {found:?}");
}

#[test]
fn the_guard_table_holds_both_unsigned_functions_with_real_definition_files() {
    let root = repository_root();
    let names: Vec<&str> = GUARDED_NAMES.iter().map(|guarded| guarded.name).collect();

    assert_eq!(names, EXPECTED_NAMES);
    for guarded in GUARDED_NAMES {
        assert_ne!(guarded.definition_files.len(), 0);
        for file in guarded.definition_files {
            let source = fs::read_to_string(root.join(file)).expect("definition file");
            assert!(
                source.contains(&format!("fn {}", guarded.name)),
                "{file} does not define {}",
                guarded.name
            );
        }
    }
}

/// A scratch workspace with `crates/` and `apps/` whose only file is
/// `relative`, a call of `guarded`.
fn plant_call(relative: &str, guarded: &GuardedName) -> tempfile::TempDir {
    let scratch = tempfile::tempdir().expect("temporary directory");
    for product_dir in ["crates", "apps"] {
        fs::create_dir_all(scratch.path().join(product_dir)).expect("product folder");
    }
    let file = scratch.path().join(relative);
    fs::create_dir_all(file.parent().expect("parent")).expect("folder");
    let source = format!("fn f(l: &L) {{ l.{}(&[]); }}\n", guarded.name);
    fs::write(&file, source).expect("write");
    scratch
}

/// The two names the guard must hold, written out here and not read from
/// the table: a name dropped from [`GUARDED_NAMES`] fails the lookups below.
const EXPECTED_NAMES: [&str; 2] = ["with_trusted_revocations", "restricted_to_allowed_pairs"];

/// The table entry of `name`.
fn guarded(name: &str) -> &'static GuardedName {
    GUARDED_NAMES
        .iter()
        .find(|guarded| guarded.name == name)
        .unwrap_or_else(|| panic!("{name} is not in the guard table"))
}

#[test]
fn a_planted_call_of_each_guarded_name_outside_the_sdk_is_found() {
    for name in EXPECTED_NAMES {
        let guarded = guarded(name);
        for planted_path in [
            "crates/node/src/x.rs",
            "crates/sdk/src/other.rs",
            "crates/core/src/deep/y.rs",
            "apps/client/src/z.rs",
        ] {
            let scratch = plant_call(planted_path, guarded);

            assert_eq!(
                offenders(scratch.path()),
                vec![format!("{planted_path}:1 ({name})")],
                "{planted_path} must be flagged for {name}"
            );
        }
    }
}

#[test]
fn a_planted_call_in_an_allowed_caller_or_a_definition_file_is_not_flagged() {
    for name in EXPECTED_NAMES {
        let guarded = guarded(name);
        for allowed_path in guarded
            .allowed_callers
            .iter()
            .chain(guarded.definition_files)
        {
            let scratch = plant_call(allowed_path, guarded);

            assert_eq!(offenders(scratch.path()), Vec::<String>::new());
        }
    }
}

#[test]
fn a_call_below_a_module_folder_named_target_or_node_modules_is_found() {
    for name in EXPECTED_NAMES {
        let guarded = guarded(name);
        for planted_path in [
            "crates/node/src/target/x.rs",
            "crates/core/src/a/node_modules/x.rs",
            "crates/crypto/src/identity_records/linking_bundle/target/x.rs",
            "apps/client/src/deep/target/node_modules/y.rs",
        ] {
            let scratch = plant_call(planted_path, guarded);

            assert_eq!(
                offenders(scratch.path()),
                vec![format!("{planted_path}:1 ({name})")],
                "{planted_path} must be flagged for {name}"
            );
        }
    }
}

#[test]
fn the_build_and_dependency_folders_of_a_crate_are_still_skipped() {
    for name in EXPECTED_NAMES {
        let guarded = guarded(name);
        for skipped in [
            "crates/node/target/x.rs",
            "crates/sdk-node/node_modules/x.rs",
            "apps/client/target/debug/x.rs",
        ] {
            let scratch = plant_call(skipped, guarded);

            assert_eq!(offenders(scratch.path()), Vec::<String>::new(), "{skipped}");
        }
    }
}

#[test]
fn the_caller_scan_sees_code_and_ignores_comments_and_strings() {
    for name in EXPECTED_NAMES {
        let guarded = guarded(name);
        let planted = format!("fn f(l: &L) {{\n    l.{name}(&[]);\n}}\n");
        let quiet = format!("// l.{name}(&[])\nconst S: &str = \"{name}\";\n");

        assert_eq!(naming_lines(&planted, guarded), vec![2]);
        assert_eq!(naming_lines(&quiet, guarded), Vec::<usize>::new());
    }
}

/// Writes `text` as the file `relative` of the scratch workspace.
fn plant_file(scratch: &tempfile::TempDir, relative: &str, text: &str) {
    let file = scratch.path().join(relative);
    fs::create_dir_all(file.parent().expect("parent")).expect("folder");
    fs::write(&file, text).expect("write");
}

#[test]
fn a_call_in_a_tests_or_benches_file_or_a_target_rooted_there_is_found() {
    // Real walk over a scratch tree: a `[lib]` or `[[bin]]` path may root a
    // compiled target in `tests/` or `benches/`, a member may nest below
    // `tests/`, and a case-folding file system resolves other spellings of the
    // folder names: the walk lists the real names and skips none of them.
    let lib = "[lib]\npath = \"tests/p/lib.rs\"\n";
    let bin = "[[bin]]\nname = \"tool\"\npath = \"benches/b.rs\"\n";
    let cases: [(&str, Option<(&str, &str)>); 8] = [
        ("crates/core/tests/h.rs", None),
        (
            "crates/core/tests/p/lib.rs",
            Some(("crates/core/Cargo.toml", lib)),
        ),
        (
            "crates/core/tests/inner/src/x.rs",
            Some(("crates/core/tests/inner/Cargo.toml", "[lib]\n")),
        ),
        (
            "crates/core/benches/b.rs",
            Some(("crates/core/Cargo.toml", bin)),
        ),
        ("crates/core/TESTS/h.rs", None),
        ("crates/core/BENCHES/b.rs", None),
        ("crates/core/te\u{17f}ts/h.rs", None),
        ("apps/client/tests/x.rs", None),
    ];
    for name in EXPECTED_NAMES {
        let guarded = guarded(name);
        for (planted_path, manifest) in cases {
            let scratch = plant_call(planted_path, guarded);
            if let Some((manifest_path, text)) = manifest {
                plant_file(&scratch, manifest_path, text);
            }

            assert_eq!(
                offenders(scratch.path()),
                vec![format!("{planted_path}:1 ({name})")],
                "{planted_path} must be flagged for {name}"
            );
        }
    }
}

#[test]
fn a_planted_call_in_a_listed_test_file_is_not_flagged() {
    for name in EXPECTED_NAMES {
        let guarded = guarded(name);
        for listed in guarded.test_callers {
            let scratch = plant_call(listed, guarded);

            assert_eq!(offenders(scratch.path()), Vec::<String>::new(), "{listed}");
        }
    }
}

#[test]
fn a_test_file_that_is_listed_for_the_other_name_only_is_flagged() {
    // The sdk ui probe names `with_trusted_revocations` and nothing else.
    let probe = "crates/sdk/tests/ui/fail/verified_join_of_a_trusted_revocation_list.rs";
    let scratch = plant_call(probe, guarded("restricted_to_allowed_pairs"));

    assert_eq!(
        offenders(scratch.path()),
        vec![format!("{probe}:1 (restricted_to_allowed_pairs)")]
    );
}

#[test]
fn the_walk_reads_every_folder_but_the_crate_level_build_folders() {
    let scratch = tempfile::tempdir().expect("temporary directory");
    for relative in [
        "crates/sdk/src/a/tests/x.rs",
        "crates/sdk/tests/y.rs",
        "crates/sdk/benches/z.rs",
        "crates/sdk/target/skipped.rs",
        "crates/sdk/node_modules/skipped.rs",
    ] {
        plant_file(&scratch, relative, "fn f() {}\n");
    }
    fs::create_dir_all(scratch.path().join("apps")).expect("apps folder");

    let mut found = walked_sources(scratch.path());
    found.sort();

    assert_eq!(
        found,
        [
            "crates/sdk/benches/z.rs",
            "crates/sdk/src/a/tests/x.rs",
            "crates/sdk/tests/y.rs",
        ]
        .map(PathBuf::from)
    );
}

#[test]
fn the_allowed_callers_are_valid_and_the_empty_list_passes() {
    let walked = walked_sources(&repository_root());

    for guarded in GUARDED_NAMES {
        assert_eq!(
            validate_allowed_callers(guarded.allowed_callers, &walked),
            Ok(()),
            "{}",
            guarded.name
        );
    }
    assert_eq!(validate_allowed_callers(&[], &walked), Ok(()));
    assert_eq!(
        validate_allowed_callers(&["crates/sdk/src/lib.rs"], &walked),
        Ok(())
    );
}

#[test]
fn an_allow_list_with_a_bad_entry_is_refused() {
    let walked = walked_sources(&repository_root());
    for bad in [
        "crates/sdk/src",
        "crates/sdk/src/*.rs",
        "crates/sdk/src/../../node/src/lib.rs",
        "/crates/sdk/src/lib.rs",
        "crates/node/src/x.rs",
        "crates/node/src/lib.rs",
        "crates/core/src/lib.rs",
        "crates/sdk-node/src/lib.rs",
        "crates/sdk/src/does_not_exist_ps469.rs",
        "crates/sdk/Cargo.toml",
        "crates/sdk/SRC/lib.rs",
    ] {
        assert!(
            validate_allowed_callers(&["crates/sdk/src/lib.rs", bad], &walked).is_err(),
            "{bad} must be refused"
        );
    }
}

#[test]
fn the_test_callers_are_valid_and_every_one_names_its_function() {
    let root = repository_root();
    let walked = walked_sources(&root);

    for guarded in GUARDED_NAMES {
        assert_ne!(guarded.test_callers.len(), 0, "{}", guarded.name);
        assert_eq!(
            validate_test_callers(guarded, guarded.test_callers, &walked, &root),
            Ok(()),
            "{}",
            guarded.name
        );
    }
    for guarded in GUARDED_NAMES {
        assert_eq!(validate_test_callers(guarded, &[], &walked, &root), Ok(()));
    }
}

#[test]
fn a_test_caller_list_with_a_bad_entry_is_refused() {
    let root = repository_root();
    let walked = walked_sources(&root);
    let good = "crates/crypto/tests/trusted_revocations.rs";
    for bad in [
        // A directory, a glob, a parent step, an absolute path.
        "crates/crypto/tests",
        "crates/crypto/tests/*.rs",
        "crates/crypto/tests/../src/lib.rs",
        "/crates/crypto/tests/it/public_surface.rs",
        // A product source path, and tests of crates the list never serves.
        "crates/crypto/src/lib.rs",
        "crates/core/src/lib.rs",
        "crates/node/tests/x.rs",
        // No such file, a spelling only a case-folding file system resolves,
        // and not a Rust file.
        "crates/crypto/tests/does_not_exist_ps1096.rs",
        "crates/crypto/TESTS/it/public_surface.rs",
        "crates/crypto/tests/capability_files.txt",
        // Real test files that name neither function in code (the SDK clippy
        // test names them in string literals only).
        "crates/sdk/tests/clippy_disallowed.rs",
        "crates/crypto/tests/support/mod.rs",
    ] {
        for guarded in GUARDED_NAMES {
            assert!(
                validate_test_callers(guarded, &[good, bad], &walked, &root).is_err(),
                "{bad} must be refused for {}",
                guarded.name
            );
        }
    }
    // A real test file that names only the other function.
    let probe = "crates/sdk/tests/ui/fail/verified_join_of_a_trusted_revocation_list.rs";
    assert!(
        validate_test_callers(
            guarded("restricted_to_allowed_pairs"),
            &[probe],
            &walked,
            &root
        )
        .is_err()
    );
    assert_eq!(
        validate_test_callers(
            guarded("with_trusted_revocations"),
            &[probe],
            &walked,
            &root
        ),
        Ok(())
    );
}
