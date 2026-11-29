// SPDX-License-Identifier: AGPL-3.0-only
//! The verdict on a served own list, row D17 of the state table (spec section
//! 3.2.1) with its anchors, section 3.10.4 points 4 and 5 and ADR 0027 section
//! 2.2 step 4.
//!
//! Every list is signed for real (`XEdDSA` and ML-DSA-87 under the keys of a
//! test account) and verified by [`VerifiedOwnList::verify`]; no verdict is
//! read from a fake. The held list of each test is the own list of device 1
//! (this device) and its sibling device 2.

use pigeon_crypto::{
    device::DeviceId,
    device_auth::{DeviceAuthKey, DeviceAuthPublicKey},
    identity_records::{RecordSigner, device_list::DeviceSet},
    registration_id::RegistrationId,
};
use pigeon_proto::identity_records::MAX_DEVICE_ENTRIES;

use super::*;
use crate::account::Account;

/// The test account of the shared mothers of `pigeon-crypto` (seed A).
const SEED: &[u8; 64] = pigeon_crypto::mothers::provisioning_a();

/// The seed of another test account (seed B): the account of an attacker.
const OTHER_SEED: &[u8; 64] = pigeon_crypto::mothers::provisioning_b();

/// The id of this device, and of its sibling.
const THIS_ID: u8 = 1;
const SIBLING_ID: u8 = 2;

fn id(value: u8) -> DeviceId {
    DeviceId::new(value).unwrap()
}

fn new_key() -> DeviceAuthPublicKey {
    DeviceAuthKey::generate_for_tests()
        .unwrap()
        .public_key()
        .unwrap()
}

/// A key above `key` in byte order: the one that wins an id both hold.
fn key_above(key: &DeviceAuthPublicKey) -> DeviceAuthPublicKey {
    loop {
        let candidate = new_key();
        if candidate.serialize() > key.serialize() {
            return candidate;
        }
    }
}

/// The devices of a list: each key listed under its id.
fn listed(entries: &[(u8, DeviceAuthPublicKey)]) -> DeviceSet {
    let mut devices = DeviceSet::new();
    for (device_id, key) in entries {
        devices.add(id(*device_id), *key).unwrap();
    }
    devices
}

/// `devices` with `key` revoked.
fn revoking(mut devices: DeviceSet, key: &DeviceAuthPublicKey) -> DeviceSet {
    devices.revoke(key).unwrap();
    devices
}

/// Signs `DeviceList` `version` with `devices` under `signer`, as a test plays
/// the device that holds the account's keys.
fn sign(signer: &RecordSigner<'_>, version: u64, devices: &DeviceSet) -> Vec<u8> {
    #[expect(
        clippy::disallowed_methods,
        reason = "reviewed site: the signer of the adoption tests, over a test account; the tests need sets the one signer of the product never builds (a set at the cap, two keys under one id)"
    )]
    let bytes = signer.device_list(version, devices, &[]);
    bytes.unwrap()
}

/// The test account of `seed`, with its device 1.
fn test_account(seed: &[u8; 64]) -> Account {
    Account::for_device(
        crate::test_seed::from_provisioning(seed).unwrap(),
        id(THIS_ID),
        RegistrationId::generate(),
    )
}

/// The own list `version` of `devices`, signed under the keys of `account`
/// and verified under them. Every key is first listed at version 1 (it is
/// signed there first and its `added_at` carried, as a writer copies it), so
/// the lists of one test agree on each key's `added_at` (spec §3.10.4 point
/// 7.3) and only the change under test tells them apart.
fn signed_list(account: &Account, version: u64, devices: &DeviceSet) -> VerifiedOwnList {
    let identity = account.identity().unwrap();
    let identity_pq = account.identity_pq().unwrap();
    let signer = RecordSigner::new(&identity, &identity_pq).unwrap();
    let first = VerifiedOwnList::verify(sign(&signer, 1, devices), signer.keys()).unwrap();
    VerifiedOwnList::verify(sign(&signer, version, first.devices()), signer.keys()).unwrap()
}

/// The test account, this device and its sibling.
struct Scene {
    account: Account,
    this: DeviceAuthPublicKey,
    sibling: DeviceAuthPublicKey,
}

impl Scene {
    fn new() -> Self {
        Self {
            account: test_account(SEED),
            this: new_key(),
            sibling: new_key(),
        }
    }

    /// This device by its key and its listing id.
    fn this_device(&self) -> ThisDevice {
        ThisDevice::new(self.this, id(THIS_ID))
    }

    /// The own list `version` of `devices`, signed and verified.
    fn list(&self, version: u64, devices: &DeviceSet) -> VerifiedOwnList {
        signed_list(&self.account, version, devices)
    }

    /// This device and its sibling, both active.
    fn both(&self) -> DeviceSet {
        listed(&[(THIS_ID, self.this), (SIBLING_ID, self.sibling)])
    }

    /// The verdict of `served` over `held`.
    fn verdict(&self, held: &VerifiedOwnList, served: &VerifiedOwnList) -> AdoptionVerdict {
        decide(held, served, &self.this_device())
    }
}

/// A list at the cap of entries (spec section 3.10.4 point 5): this device and
/// `fillers`, each filler listed and revoked in turn under one id, so that the
/// set holds exactly [`MAX_DEVICE_ENTRIES`] entries when `fillers` has one
/// fewer.
fn crowded(scene: &Scene, fillers: &[DeviceAuthPublicKey]) -> DeviceSet {
    let mut devices = listed(&[(THIS_ID, scene.this)]);
    for filler in fillers {
        devices.add(id(SIBLING_ID), *filler).unwrap();
        devices.revoke(filler).unwrap();
    }
    devices
}

fn fillers(count: usize) -> Vec<DeviceAuthPublicKey> {
    (0..count).map(|_| new_key()).collect()
}

// Row D17, precondition "both lists are lists of the own account" (spec
// section 3.10.2 and 3.10.4 point 4, as `VerifiedJoin::of` refuses
// `WrongAccount`)

/// D17: a list that verified under the keys of another account is never
/// adopted, even when it is newer, lists this device and its sibling as
/// active and adds a key: every other check of the row passes, so only the
/// account check refuses it.
#[test]
fn a_newer_served_list_of_another_account_is_not_adopted() {
    let scene = Scene::new();
    let held = scene.list(2, &scene.both());
    let mut devices = scene.both();
    devices.add(id(3), new_key()).unwrap();
    let served = signed_list(&test_account(OTHER_SEED), 3, &devices);

    assert_eq!(
        scene.verdict(&held, &served),
        AdoptionVerdict::Keep(KeepReason::OtherAccount)
    );
}

// Row D17, check "the served version is above the held one" (ADR 0027 2.2 step 4)

/// D17: a newer list that lists a key more is adopted: the common case, a
/// sibling linked after the last keep.
#[test]
fn a_newer_served_list_that_lists_one_more_device_is_adopted() {
    let scene = Scene::new();
    let held = scene.list(2, &scene.both());
    let mut devices = scene.both();
    devices.add(id(3), new_key()).unwrap();
    let served = scene.list(3, &devices);

    assert_eq!(scene.verdict(&held, &served), AdoptionVerdict::Adopt);
}

/// D17: the served list may be more revoked than the held one: the join of a
/// tombstone is the tombstone, so it is a superset and is adopted.
#[test]
fn a_newer_served_list_that_revokes_a_sibling_is_adopted() {
    let scene = Scene::new();
    let held = scene.list(2, &scene.both());
    let served = scene.list(3, &revoking(scene.both(), &scene.sibling));

    assert_eq!(scene.verdict(&held, &served), AdoptionVerdict::Adopt);
}

/// D17 and §3.10.4 point 4: a served list that holds a sibling key as a
/// standby (two siblings linked at once under one id) is still adopted: the
/// rule asks only that this device is the active holder of its own id.
#[test]
fn a_newer_served_list_with_a_standby_sibling_is_adopted() {
    let scene = Scene::new();
    let held = scene.list(2, &scene.both());
    let small = new_key();
    let large = key_above(&small);
    let mut devices = scene.both();
    devices = devices
        .merge(&listed(&[(3, small)]))
        .unwrap()
        .merge(&listed(&[(3, large)]))
        .unwrap();
    let served = scene.list(3, &devices);

    assert_eq!(scene.verdict(&held, &served), AdoptionVerdict::Adopt);
}

/// D17: an equal version is a fork, not a successor: not adopted, even when
/// it lists a key more.
#[test]
fn a_served_list_of_the_held_version_is_not_adopted() {
    let scene = Scene::new();
    let held = scene.list(2, &scene.both());
    let mut devices = scene.both();
    devices.add(id(3), new_key()).unwrap();
    let served = scene.list(2, &devices);

    assert_eq!(
        scene.verdict(&held, &served),
        AdoptionVerdict::Keep(KeepReason::NotNewer)
    );
}

/// D17: a lower version is not adopted, even when it lists a key more.
#[test]
fn a_served_list_below_the_held_version_is_not_adopted() {
    let scene = Scene::new();
    let held = scene.list(4, &scene.both());
    let mut devices = scene.both();
    devices.add(id(3), new_key()).unwrap();
    let served = scene.list(2, &devices);

    assert_eq!(
        scene.verdict(&held, &served),
        AdoptionVerdict::Keep(KeepReason::NotNewer)
    );
}

// Row D17, check "the held list joined with the served one is the served one"
// (§3.10.4 point 4, "An owner device adopts and never joins")

/// D17: a newer list that lacks a key the held list keeps is not a superset.
#[test]
fn a_newer_served_list_that_lacks_a_kept_device_is_not_adopted() {
    let scene = Scene::new();
    let held = scene.list(2, &scene.both());
    let served = scene.list(3, &listed(&[(THIS_ID, scene.this)]));

    assert_eq!(
        scene.verdict(&held, &served),
        AdoptionVerdict::Keep(KeepReason::NotSuperset)
    );
}

/// D17: a newer list that lists as active a key the held list revoked would
/// bring the revoked key back: not a superset.
#[test]
fn a_newer_served_list_that_lists_a_revoked_key_as_active_is_not_adopted() {
    let scene = Scene::new();
    let held = scene.list(3, &revoking(scene.both(), &scene.sibling));
    let served = scene.list(4, &scene.both());

    assert_eq!(
        scene.verdict(&held, &served),
        AdoptionVerdict::Keep(KeepReason::NotSuperset)
    );
}

/// D17 and §3.10.4 point 3: the join keeps the smaller id of a key, so a kept
/// key listed under a larger id makes the join differ from the served list.
#[test]
fn a_newer_served_list_that_lists_a_kept_key_under_a_larger_id_is_not_adopted() {
    let scene = Scene::new();
    let held = scene.list(2, &scene.both());
    let served = scene.list(3, &listed(&[(THIS_ID, scene.this), (9, scene.sibling)]));

    assert_eq!(
        scene.verdict(&held, &served),
        AdoptionVerdict::Keep(KeepReason::NotSuperset)
    );
}

/// D17 and §3.10.4 point 5 (D17 text: a join refused at the cap means the
/// served list is no superset): the join passes 1 024 entries, so the list is
/// not adopted and the verdict says why, for the caller that still commits the
/// observation of the list.
#[test]
fn a_newer_served_list_whose_join_passes_the_cap_is_not_adopted() {
    let scene = Scene::new();
    let held_fillers = fillers(MAX_DEVICE_ENTRIES - 1);
    let held = scene.list(10, &crowded(&scene, &held_fillers));
    // One filler of the held list is replaced by a key the held list lacks.
    let mut served_fillers = held_fillers[..MAX_DEVICE_ENTRIES - 2].to_vec();
    served_fillers.push(new_key());
    let served = scene.list(11, &crowded(&scene, &served_fillers));

    assert_eq!(
        scene.verdict(&held, &served),
        AdoptionVerdict::Keep(KeepReason::MergeRefusedAtTheCap)
    );
}

/// D17 (control of the cap row): a newer list at the cap that holds the same
/// keys as the held one has a join at the cap, not past it: adopted.
#[test]
fn a_newer_served_list_with_the_same_keys_at_the_cap_is_adopted() {
    let scene = Scene::new();
    let shared = fillers(MAX_DEVICE_ENTRIES - 1);
    let held = scene.list(10, &crowded(&scene, &shared));
    let served = scene.list(11, &crowded(&scene, &shared));

    assert_eq!(scene.verdict(&held, &served), AdoptionVerdict::Adopt);
}

// Row D17, check "the served list lists the own key as the active holder of
// its listing id"

/// D17: a list that revokes this device is not adopted (it teaches the
/// observed set through D15 and D16 only).
#[test]
fn a_newer_served_list_that_revokes_this_device_is_not_adopted() {
    let scene = Scene::new();
    let held = scene.list(2, &scene.both());
    let served = scene.list(3, &revoking(scene.both(), &scene.this));

    assert_eq!(
        scene.verdict(&held, &served),
        AdoptionVerdict::Keep(KeepReason::ThisDeviceRevoked)
    );
}

/// D17 and §3.10.4 point 7.2: a list whose floor revokes this device by
/// omission (its tombstone compacted away, its `added_at` below the floor) is
/// a superset and still not adopted, for the same reason as a tombstone.
#[test]
fn a_newer_served_list_whose_floor_revokes_this_device_is_not_adopted() {
    let scene = Scene::new();
    let held = scene.list(1, &crowded(&scene, &fillers(MAX_DEVICE_ENTRIES - 1)));
    let mut devices = held.devices().clone();
    devices.revoke(&scene.this).unwrap();
    // At the cap the addition compacts under floor 2: every tombstone, this
    // device's included, was first listed at 1 and is dropped.
    devices.add_compacting(id(3), new_key(), 2).unwrap();
    let identity = scene.account.identity().unwrap();
    let identity_pq = scene.account.identity_pq().unwrap();
    let signer = RecordSigner::new(&identity, &identity_pq).unwrap();
    let served = VerifiedOwnList::verify(sign(&signer, 2, &devices), signer.keys()).unwrap();
    assert_eq!(served.devices().status(&scene.this), None);
    assert_eq!(served.devices().floor(), 2);

    assert_eq!(
        scene.verdict(&held, &served),
        AdoptionVerdict::Keep(KeepReason::ThisDeviceRevoked)
    );
}

/// D17: a superset that does not know this device's key at all, and whose
/// floor does not revoke it (neither list ever listed it), is not adopted:
/// this device is not the holder, and it is not revoked either.
#[test]
fn a_newer_served_list_that_never_listed_this_device_is_not_adopted() {
    let scene = Scene::new();
    let held = scene.list(2, &listed(&[(SIBLING_ID, scene.sibling)]));
    let served = scene.list(3, &listed(&[(SIBLING_ID, scene.sibling), (3, new_key())]));

    assert_eq!(
        scene.verdict(&held, &served),
        AdoptionVerdict::Keep(KeepReason::ThisDeviceNotActiveHolder)
    );
}

/// D17 and §3.10.4 point 4: a list that gives the id of this device to a
/// larger key that is not revoked makes this device a standby key (valid for
/// nothing): not adopted.
#[test]
fn a_newer_served_list_that_makes_this_device_a_standby_key_is_not_adopted() {
    let scene = Scene::new();
    let held = scene.list(2, &scene.both());
    let usurper = key_above(&scene.this);
    let devices = scene.both().merge(&listed(&[(THIS_ID, usurper)])).unwrap();
    let served = scene.list(3, &devices);

    assert_eq!(
        scene.verdict(&held, &served),
        AdoptionVerdict::Keep(KeepReason::ThisDeviceNotActiveHolder)
    );
}

/// D17: a superset that lists this device under a smaller id than its listing
/// id (the join keeps the smaller id, so it is a superset) is not adopted: this
/// device is not the active holder of its listing id.
#[test]
fn a_newer_served_list_that_lists_this_device_under_another_id_is_not_adopted() {
    let scene = Scene::new();
    let listing_id = 3;
    let held = scene.list(
        2,
        &listed(&[(SIBLING_ID, scene.sibling), (listing_id, scene.this)]),
    );
    let served = scene.list(
        3,
        &listed(&[(SIBLING_ID, scene.sibling), (THIS_ID, scene.this)]),
    );
    let this_device = ThisDevice::new(scene.this, id(listing_id));

    let verdict = decide(&held, &served, &this_device);

    assert_eq!(
        verdict,
        AdoptionVerdict::Keep(KeepReason::ThisDeviceNotActiveHolder)
    );
}

// Row D17: the checks run in the order of the row

/// D17, order: the version check comes before the superset check.
#[test]
fn an_equal_version_is_refused_as_not_newer_before_the_superset_check() {
    let scene = Scene::new();
    let held = scene.list(2, &scene.both());
    let served = scene.list(2, &listed(&[(THIS_ID, scene.this)]));

    assert_eq!(
        scene.verdict(&held, &served),
        AdoptionVerdict::Keep(KeepReason::NotNewer)
    );
}

/// D17, order: the superset check comes before the holder check: a list that
/// lacks a kept key and revokes this device is refused as no superset.
#[test]
fn a_list_without_a_kept_key_that_revokes_this_device_is_refused_as_no_superset() {
    let scene = Scene::new();
    let held = scene.list(2, &scene.both());
    let mut devices = listed(&[(THIS_ID, scene.this)]);
    devices.revoke(&scene.this).unwrap();
    let served = scene.list(3, &devices);

    assert_eq!(
        scene.verdict(&held, &served),
        AdoptionVerdict::Keep(KeepReason::NotSuperset)
    );
}
