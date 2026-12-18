// SPDX-License-Identifier: AGPL-3.0-only
//! The offered-key verdicts (ADR 0025 section 2.8.4, A9; ADR 0027 section 2.3),
//! on lists the product's own signers made and on sets of real keys.

use std::time::{Duration, SystemTime, UNIX_EPOCH};

use pigeon_crypto::{
    clock::Clock,
    device::DeviceId,
    device_auth::{DeviceAuthKey, DeviceAuthPublicKey},
    error::RecordError,
    identity_records::{
        RecordSigner,
        device_list::{DeviceSet, DeviceStatus},
    },
    registration_id::RegistrationId,
};

use pigeon_proto::identity_records::{DeviceEntry, DeviceList, DeviceState, RecordExtras};

use super::{OfferedRefusal, keep, next_base, nothing_left_to_sign};
use crate::{
    account::Account,
    own_list::{
        OwnListChange, VerifiedJoin, VerifiedOwnList, granted_for_tests, sign_own_list,
        tests::sign_fields,
    },
    registration::{first_records_for_tests, network_ids},
};

/// The `added_at` source of a verdict that has no other list than the ones it
/// judges: it gives no key an `added_at`.
fn nowhere(_: &DeviceAuthPublicKey) -> Option<u64> {
    None
}

/// The `added_at` source of a verdict that also reads the list `devices`.
fn from(devices: &DeviceSet) -> impl Fn(&DeviceAuthPublicKey) -> Option<u64> + '_ {
    |key| devices.added_at(key)
}

/// A clock for the prekeys of the first records; no verdict reads it.
struct FixedClock;

impl Clock for FixedClock {
    fn now(&self) -> SystemTime {
        UNIX_EPOCH + Duration::from_hours(500_000)
    }
}

fn id(value: u8) -> DeviceId {
    DeviceId::new(value).unwrap()
}

fn new_key() -> DeviceAuthPublicKey {
    DeviceAuthKey::generate_for_tests()
        .unwrap()
        .public_key()
        .unwrap()
}

/// The join of the first list of a test account and the list that links the
/// returned `sibling` and `second` keys, signed by the product's one signer.
fn join_with_two_linked_keys() -> (VerifiedJoin, DeviceAuthPublicKey, DeviceAuthPublicKey) {
    let account = Account::for_device(
        pigeon_crypto::mothers::seed_a().unwrap(),
        id(1),
        RegistrationId::new(7).unwrap(),
    );
    let identity = account.identity().unwrap();
    let identity_pq = account.identity_pq().unwrap();
    let signer = RecordSigner::new(&identity, &identity_pq).unwrap();
    let records = first_records_for_tests(
        &account,
        &DeviceAuthKey::generate_for_tests().unwrap(),
        network_ids(&[b"public".to_vec()]).unwrap(),
        &FixedClock,
    )
    .unwrap();
    let first = VerifiedOwnList::verify(records.device_list, signer.keys()).unwrap();
    let account_id = account.account_id().unwrap();
    let (sibling, second) = (new_key(), new_key());
    let mut list = first;
    for key in [sibling, second] {
        let join = VerifiedJoin::of(&account_id, &[&list]).unwrap();
        let granted = granted_for_tests(&account, OwnListChange::ListLinked(key)).unwrap();
        let next = sign_own_list(&account, &join, &[], granted).unwrap();
        let kept = next.into_intended().without_exemption();
        list = VerifiedOwnList::verify(kept.into_bytes(), signer.keys()).unwrap();
    }
    (
        VerifiedJoin::of(&account_id, &[&list]).unwrap(),
        sibling,
        second,
    )
}

fn listed(entries: &[(u8, DeviceAuthPublicKey)]) -> DeviceSet {
    let mut devices = DeviceSet::new();
    for (device, key) in entries {
        devices.add(id(*device), *key).unwrap();
    }
    devices
}

fn revoking(mut devices: DeviceSet, key: &DeviceAuthPublicKey) -> DeviceSet {
    devices.revoke(key).unwrap();
    devices
}

/// The failure rule: every offered key is revoked in the devices of the next
/// list, and the revoked keys are named. Kills: an offered key left listed, a
/// key revoked that was not offered.
#[test]
fn every_offered_key_is_revoked_in_the_next_base() {
    let (join, sibling, second) = join_with_two_linked_keys();

    let base = next_base(&join, &[sibling], None, nowhere).unwrap();

    assert_eq!(base.revoked(), [sibling]);
    assert!(matches!(
        base.devices().status(&sibling),
        Some(DeviceStatus::Revoked(_))
    ));
    assert!(matches!(
        base.devices().status(&second),
        Some(DeviceStatus::Active(_))
    ));
}

/// The key the publication in progress listed again is not revoked: it is
/// offered by an earlier round of the same publication. Kills: a listing key
/// that is revoked like any other offered key.
#[test]
fn the_key_an_earlier_round_listed_stays_listed() {
    let (join, sibling, second) = join_with_two_linked_keys();

    let base = next_base(&join, &[sibling, second], Some(&second), nowhere).unwrap();

    assert_eq!(base.revoked(), [sibling]);
    assert!(matches!(
        base.devices().status(&second),
        Some(DeviceStatus::Active(_))
    ));
}

/// An offered key that no list of the join names is local corruption, and the
/// base is refused. Kills: a key skipped when it is unknown.
#[test]
fn an_offered_key_that_no_list_names_is_refused() {
    let (join, _, _) = join_with_two_linked_keys();

    assert_eq!(
        next_base(&join, &[new_key()], None, nowhere),
        Err(RecordError::UnknownDevice)
    );
}

/// A kept list must revoke every earlier offered key, except the one offered
/// now. Kills: an earlier key that may stay listed, the key offered now that is
/// refused for being listed.
#[test]
fn a_kept_list_must_revoke_every_earlier_offered_key_but_the_one_offered_now() {
    let (earlier, now) = (new_key(), new_key());
    let both_listed = listed(&[(2, earlier), (3, now)]);

    assert_eq!(
        keep(&[earlier], Some(&now), &both_listed, nowhere),
        Err(OfferedRefusal::UnrevokedEarlierKey)
    );
    assert_eq!(
        keep(&[earlier], None, &both_listed, nowhere),
        Err(OfferedRefusal::UnrevokedEarlierKey)
    );
    let change = keep(
        &[earlier],
        Some(&now),
        &revoking(both_listed, &earlier),
        nowhere,
    )
    .unwrap();
    assert_eq!(change.add(), Some(&now));
    assert_eq!(change.settled(), [earlier]);
}

/// The key offered now must be listed, and the unrevoked earlier key is judged
/// first. Kills: the two checks swapped, an offered key that is not listed.
#[test]
fn the_key_offered_now_must_be_listed_after_the_earlier_keys_are_judged() {
    let (earlier, now) = (new_key(), new_key());
    let only_earlier = listed(&[(2, earlier)]);

    assert_eq!(
        keep(&[], Some(&now), &only_earlier, nowhere),
        Err(OfferedRefusal::OfferedKeyUnlisted)
    );
    assert_eq!(
        keep(&[earlier], Some(&now), &only_earlier, nowhere),
        Err(OfferedRefusal::UnrevokedEarlierKey)
    );
}

/// A list that revokes the key offered now settles it at once, and a list that
/// offers nothing changes nothing. Kills: a settled key taken from the record
/// alone, an offered key that is never settled.
#[test]
fn a_list_settles_the_keys_it_revokes_among_the_record_and_the_offered_key() {
    let now = new_key();
    let revoked_now = revoking(listed(&[(3, now)]), &now);

    let change = keep(&[], Some(&now), &revoked_now, nowhere).unwrap();

    assert_eq!(change.add(), Some(&now));
    assert_eq!(change.settled(), [now]);
    let quiet = keep(&[], None, &listed(&[(1, new_key())]), nowhere).unwrap();
    assert_eq!((quiet.add(), quiet.settled()), (None, [].as_slice()));
}

/// One entry of a list to sign: key, device id, whether it is a tombstone, and
/// `added_at`.
type Entry = (DeviceAuthPublicKey, u8, bool, u64);

/// Signs a `DeviceList` of `version` with the checkpoint `floor` that holds
/// `entries`, dual-signed by the keys of `account` over its own signed message:
/// the writer API of the product cannot sign a chosen floor, `added_at` or two
/// lists of one version with other content, and these tests need all three.
fn sign_entries(account: &Account, version: u64, floor: u64, entries: &[Entry]) -> VerifiedOwnList {
    let identity = account.identity().unwrap();
    let identity_pq = account.identity_pq().unwrap();
    let signer = RecordSigner::new(&identity, &identity_pq).unwrap();
    let mut devices: Vec<DeviceEntry> = entries
        .iter()
        .map(|(key, device_id, revoked, added_at)| DeviceEntry {
            auth_public_key: key.serialize(),
            device_id: *device_id,
            state: if *revoked {
                DeviceState::Revoked
            } else {
                DeviceState::Listed
            },
            added_at: *added_at,
        })
        .collect();
    devices.sort_by_key(|entry| entry.auth_public_key);
    let fields = DeviceList {
        account_id: *signer.keys().account_id().as_bytes(),
        version,
        floor,
        compacted_count: u32::from(floor > 0),
        devices,
        extras: RecordExtras::empty(),
    };
    let bytes = sign_fields(account, fields);
    VerifiedOwnList::verify(bytes, signer.keys()).unwrap()
}

/// Signs `DeviceList` `version` of `devices` under the keys of `account`, as a
/// test plays a device that holds the account's keys. Every key is first listed
/// at version 1, so the lists of one test agree on each key's `added_at` and
/// only the change under test tells them apart.
fn signed_list(account: &Account, version: u64, devices: &DeviceSet) -> VerifiedOwnList {
    let mut entries: Vec<Entry> = devices
        .active()
        .into_iter()
        .map(|(device_id, key)| (key, device_id.get(), false, 1))
        .collect();
    for key in devices.revoked() {
        let Some(DeviceStatus::Revoked(device_id)) = devices.status(&key) else {
            unreachable!("`revoked` names revoked keys");
        };
        entries.push((key, device_id.get(), true, 1));
    }
    sign_entries(account, version, 0, &entries)
}

/// The account of the tests of the rule of what is left to sign, and its keys.
struct Lists {
    account: Account,
    this: DeviceAuthPublicKey,
    sibling: DeviceAuthPublicKey,
    second: DeviceAuthPublicKey,
}

impl Lists {
    fn new() -> Self {
        Self {
            account: Account::for_device(
                pigeon_crypto::mothers::seed_a().unwrap(),
                id(1),
                RegistrationId::new(7).unwrap(),
            ),
            this: new_key(),
            sibling: new_key(),
            second: new_key(),
        }
    }

    fn list(&self, version: u64, devices: &DeviceSet) -> VerifiedOwnList {
        signed_list(&self.account, version, devices)
    }

    /// This device and the sibling, both active.
    fn both(&self) -> DeviceSet {
        listed(&[(1, self.this), (2, self.sibling)])
    }

    /// The base of the next list from `lists` with `offered` revoked.
    fn base(&self, lists: &[&VerifiedOwnList], offered: &[DeviceAuthPublicKey]) -> super::NextBase {
        let join = VerifiedJoin::of(&self.account.account_id().unwrap(), lists).unwrap();
        next_base(&join, offered, None, nowhere).unwrap()
    }
}

/// Nothing is left to sign when the served list holds the next devices and the
/// kept list is the served one, is absent, or is older. Kills: a part of the
/// condition on the kept list dropped, or two of them joined by `&&`.
#[test]
fn a_served_list_that_holds_the_next_devices_leaves_nothing_to_sign_unless_the_kept_list_is_newer()
{
    let lists = Lists::new();
    let served = lists.list(2, &lists.both());
    let older = lists.list(1, &listed(&[(1, lists.this)]));

    let alone = lists.base(&[&served], &[]);
    let after_older = lists.base(&[&older, &served], &[]);

    assert!(nothing_left_to_sign(&alone, None, &served), "no kept list");
    assert!(
        nothing_left_to_sign(&alone, Some(&served), &served),
        "the served one"
    );
    assert!(
        nothing_left_to_sign(&after_older, Some(&older), &served),
        "an older one"
    );
}

/// A key recorded for the failure rule is a change to sign, even when the
/// served list shows it revoked and holds the devices of the base. Kills: the
/// record of offered keys not read.
#[test]
fn a_recorded_offered_key_is_left_to_sign_though_the_served_list_shows_it_revoked() {
    let lists = Lists::new();
    let kept = lists.list(2, &lists.both());
    let served = lists.list(3, &revoking(lists.both(), &lists.sibling));
    let base = lists.base(&[&kept, &served], &[lists.sibling]);

    assert_eq!(base.devices(), served.devices(), "only the record differs");
    assert!(!nothing_left_to_sign(&base, Some(&kept), &served));
}

/// A device that the join holds and the served list lacks is left to sign.
/// Kills: the comparison of the devices dropped or inverted.
#[test]
fn a_device_the_join_holds_and_the_served_list_lacks_is_left_to_sign() {
    let lists = Lists::new();
    let served = lists.list(2, &lists.both());
    let received = lists.list(2, &listed(&[(1, lists.this), (2, lists.second)]));
    let base = lists.base(&[&served, &received], &[]);

    assert!(!nothing_left_to_sign(&base, None, &served));
}

/// A kept list newer than the served one is left to sign, though the devices
/// are the same: no node serves it, and a new device refuses a served list
/// older than the one it was given. Kills: the version of the kept list not
/// compared, `<` for `>`.
#[test]
fn a_kept_list_newer_than_the_served_one_is_left_to_sign_with_the_same_devices() {
    let lists = Lists::new();
    let served = lists.list(2, &lists.both());
    let kept = lists.list(3, &lists.both());
    let base = lists.base(&[&kept, &served], &[]);

    assert_eq!(base.devices(), served.devices(), "only the version differs");
    assert!(!nothing_left_to_sign(&base, Some(&kept), &served));
}

/// A kept list with the version of the served one and other bytes is left to
/// sign: a new device refuses a different list of the version it was given.
/// Kills: the bytes not compared, `<=` for `<`.
#[test]
fn a_kept_list_with_the_served_version_and_other_bytes_is_left_to_sign() {
    let lists = Lists::new();
    let kept = lists.list(2, &lists.both());
    let served = lists.list(2, &revoking(lists.both(), &lists.sibling));
    let base = lists.base(&[&kept, &served], &[]);

    assert_eq!(base.devices(), served.devices(), "only the bytes differ");
    assert_eq!(kept.version(), served.version());
    assert!(!nothing_left_to_sign(&base, Some(&kept), &served));
}

mod floor;
