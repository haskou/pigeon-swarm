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

use super::{OfferedRefusal, keep, next_base};
use crate::{
    account::Account,
    own_list::{OwnListChange, VerifiedJoin, VerifiedOwnList, sign_own_list},
    registration::{first_records, network_ids},
};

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
    let records = first_records(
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
        let next = sign_own_list(&account, &join, &[], OwnListChange::ListLinked(key)).unwrap();
        list = VerifiedOwnList::verify(next.into_intended().into_bytes(), signer.keys()).unwrap();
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

    let base = next_base(&join, &[sibling], None).unwrap();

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

    let base = next_base(&join, &[sibling, second], Some(&second)).unwrap();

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
        next_base(&join, &[new_key()], None),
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
        keep(&[earlier], Some(&now), &both_listed),
        Err(OfferedRefusal::UnrevokedEarlierKey)
    );
    assert_eq!(
        keep(&[earlier], None, &both_listed),
        Err(OfferedRefusal::UnrevokedEarlierKey)
    );
    let change = keep(&[earlier], Some(&now), &revoking(both_listed, &earlier)).unwrap();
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
        keep(&[], Some(&now), &only_earlier),
        Err(OfferedRefusal::OfferedKeyUnlisted)
    );
    assert_eq!(
        keep(&[earlier], Some(&now), &only_earlier),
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

    let change = keep(&[], Some(&now), &revoked_now).unwrap();

    assert_eq!(change.add(), Some(&now));
    assert_eq!(change.settled(), [now]);
    let quiet = keep(&[], None, &listed(&[(1, new_key())])).unwrap();
    assert_eq!((quiet.add(), quiet.settled()), (None, [].as_slice()));
}
