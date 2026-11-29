// SPDX-License-Identifier: AGPL-3.0-only
//! What a contact reloads after a restart is what it held before (ADR 0011
//! section 2.6, merge list, point 5): a key the join refused at the 1 024-entry
//! cap, a standby key, or a key listed under another id is not made active by a
//! reread, a restart or the next list; a revocation learned at the cap is stored
//! with the list that carried it. The profile is a real `SQLCipher` file, the
//! lists are really signed, and a restart is the profile opened again from its
//! file.
//!
//! Each case is checked on the contact the accept returns, on the same handle
//! read again, and after `Disk::open`.

use pigeon_crypto::{
    device::DeviceId,
    device_auth::{DeviceAuthKey, DeviceAuthPublicKey},
    identity_records::device_list::{DeviceSet, DeviceStatus, VerifiedDeviceList},
};
use pigeon_proto::identity_records::MAX_DEVICE_ENTRIES;
use pigeon_store::{
    contacts::{self, ContactRecord, SignedRecord},
    error::{ContactError, StoreError},
};

use super::super::{Disk, PUBLIC, Person, alice, damage_stored_record, fixture::device, held};
use crate::{contacts::StoredContact, error::SdkError, profile::Profile};

fn new_key() -> DeviceAuthPublicKey {
    DeviceAuthKey::generate_for_tests()
        .unwrap()
        .public_key()
        .unwrap()
}

/// Two keys, the smaller first, as a list orders them.
fn two_keys() -> (DeviceAuthPublicKey, DeviceAuthPublicKey) {
    let (first, second) = (new_key(), new_key());
    if first.serialize() < second.serialize() {
        (first, second)
    } else {
        (second, first)
    }
}

/// `devices` with `count` more keys, each added under id 2 and revoked at once
/// (a revoked holder frees the id, so one id serves them all).
fn add_revoked_fillers(devices: &mut DeviceSet, count: usize) -> Vec<DeviceAuthPublicKey> {
    (0..count)
        .map(|_| {
            let key = new_key();
            devices.add(device(2), key).unwrap();
            devices.revoke(&key).unwrap();
            key
        })
        .collect()
}

fn is_active(contact: &StoredContact, key: &DeviceAuthPublicKey) -> bool {
    matches!(
        contact.device_list().devices().status(key),
        Some(DeviceStatus::Active(_))
    )
}

fn status(contact: &StoredContact, key: &DeviceAuthPublicKey) -> Option<DeviceStatus> {
    contact.device_list().devices().status(key)
}

fn active(contact: &StoredContact) -> Vec<(DeviceId, DeviceAuthPublicKey)> {
    contact.device_list().devices().active()
}

/// Alice, her `IdentityDoc` and her records in one profile.
struct Cap {
    alice: Person,
    doc: Vec<u8>,
}

impl Cap {
    fn new() -> Self {
        let alice = alice();
        let doc = alice.identity_doc(1, &[PUBLIC]);
        Self { alice, doc }
    }

    /// The key of device 1.
    fn k1(&self) -> DeviceAuthPublicKey {
        self.alice.device_key.public_key().unwrap()
    }

    /// Device 1 and the `others`, each `(id, key)`.
    fn listing(&self, others: &[(u8, DeviceAuthPublicKey)]) -> DeviceSet {
        let mut devices = self.alice.first_devices();
        for (number, key) in others {
            devices.add(device(*number), *key).unwrap();
        }
        devices
    }

    /// The list `devices` at `version`, signed. Every key is first listed at
    /// version 1 (it is signed there first and its `added_at` carried, as a
    /// writer copies it), so the lists of one test agree on each key's
    /// `added_at` (spec §3.10.4 point 7.1).
    fn list(&self, version: u64, devices: &DeviceSet) -> Vec<u8> {
        let keys = self.alice.account.keys().unwrap();
        let first =
            VerifiedDeviceList::verify(&self.alice.device_list(1, devices), keys, None).unwrap();
        self.alice.device_list(version, first.devices())
    }

    /// Accepts the list `devices` at `version`.
    fn accept(
        &self,
        profile: &Profile,
        version: u64,
        devices: &DeviceSet,
    ) -> Result<StoredContact, SdkError> {
        let list = self.list(version, devices);
        profile.accept_contact(&self.alice.account_id(), &self.doc, &list)
    }

    /// The contact read again from the same handle, then after a restart.
    fn views(&self, disk: &Disk, profile: &Profile) -> [(&'static str, StoredContact); 2] {
        [
            ("reread", held(profile, &self.alice)),
            ("restart", held(&disk.open(), &self.alice)),
        ]
    }

    /// The record the store holds for Alice.
    fn record(&self, profile: &Profile) -> ContactRecord {
        contacts::load(&profile.database, &self.alice.account_id())
            .unwrap()
            .unwrap()
    }

    /// The pinned pairs of the stored record, empty when it has no guard.
    fn pinned(&self, profile: &Profile) -> Vec<(DeviceId, DeviceAuthPublicKey)> {
        self.record(profile)
            .reload_guard()
            .map_or_else(Vec::new, |guard| guard.pinned().to_vec())
    }
}

/// A list of device 1, device 5 and `fillers` revoked keys under id 2: the
/// entry cap with 1 022 fillers, one entry fewer for each filler fewer.
fn list_with_fillers(
    cap: &Cap,
    device_five: DeviceAuthPublicKey,
    fillers: usize,
) -> (DeviceSet, Vec<DeviceAuthPublicKey>) {
    let mut devices = cap.listing(&[(5, device_five)]);
    let keys = add_revoked_fillers(&mut devices, fillers);
    (devices, keys)
}

// R1 and R3.

#[test]
fn a_device_refused_at_the_cap_stays_refused_after_a_reread_and_a_restart() {
    let (disk, profile) = Disk::new();
    let cap = Cap::new();
    let (k1, device_five) = (cap.k1(), new_key());
    // Version 10: devices 1 and 5 and 1 021 revoked keys, 1 023 entries.
    let (filled, fillers) = list_with_fillers(&cap, device_five, MAX_DEVICE_ENTRIES - 3);
    cap.accept(&profile, 10, &filled).unwrap();
    // Version 21 lists device 1 and the new devices 3 and 4: the union is 1 025
    // entries, so the join keeps its held entries and takes neither.
    let (three, four) = (new_key(), new_key());
    let newer = cap.listing(&[(3, three), (4, four)]);

    let accepted = cap.accept(&profile, 21, &newer).unwrap();

    assert_eq!(status(&accepted, &three), None);
    assert_eq!(status(&accepted, &four), None);
    for (step, contact) in cap.views(&disk, &profile) {
        assert_eq!(contact.device_list().version(), 21, "{step}");
        // A refused device is unknown, not stored as revoked.
        assert_eq!(status(&contact, &three), None, "{step}: device 3");
        assert_eq!(status(&contact, &four), None, "{step}: device 4");
        assert!(
            !is_active(&contact, &device_five),
            "{step}: device 5 is pinned"
        );
        assert_eq!(active(&contact), vec![(device(1), k1)], "{step}");
    }
    assert_eq!(cap.pinned(&profile), vec![(device(5), device_five)]);
    // No refused key entered the revoked set: only the fillers are in it.
    assert_eq!(cap.record(&profile).revoked_keys().len(), fillers.len());
    assert_eq!(fillers.len(), MAX_DEVICE_ENTRIES - 3);
    // Control: the served list alone, with nothing the contact holds, has
    // devices 3 and 4 active. Only the guard keeps them out.
    let alone =
        VerifiedDeviceList::verify(&cap.list(21, &newer), accepted.identity_doc().keys(), None)
            .unwrap();
    assert!(alone.active_device(device(3)).is_some());
    assert!(alone.active_device(device(4)).is_some());
}

#[test]
fn below_the_cap_the_devices_of_a_newer_list_are_active_before_and_after_a_restart() {
    let (disk, profile) = Disk::new();
    let cap = Cap::new();
    let (k1, three) = (cap.k1(), new_key());
    cap.accept(&profile, 10, &cap.alice.first_devices())
        .unwrap();

    let accepted = cap
        .accept(&profile, 21, &cap.listing(&[(3, three)]))
        .unwrap();

    assert!(is_active(&accepted, &three));
    for (step, contact) in cap.views(&disk, &profile) {
        assert!(is_active(&contact, &three), "{step}");
        assert_eq!(
            active(&contact),
            vec![(device(1), k1), (device(3), three)],
            "{step}"
        );
    }
    assert!(cap.record(&profile).reload_guard().is_none());
}

// R2 and R4.

#[test]
fn a_revocation_learned_at_the_cap_survives_a_restart() {
    let (disk, profile) = Disk::new();
    let cap = Cap::new();
    let device_five = new_key();
    // Version 10: devices 1 and 5 and 1 022 revoked keys, the entry cap.
    let (filled, fillers) = list_with_fillers(&cap, device_five, MAX_DEVICE_ENTRIES - 2);
    cap.accept(&profile, 10, &filled).unwrap();
    // Version 21 revokes device 5 and adds nothing: it fits.
    let mut revoking = cap.alice.first_devices();
    revoking.add(device(5), device_five).unwrap();
    revoking.revoke(&device_five).unwrap();

    cap.accept(&profile, 21, &revoking).unwrap();

    for (step, contact) in cap.views(&disk, &profile) {
        assert_eq!(
            status(&contact, &device_five),
            Some(DeviceStatus::Revoked(device(5))),
            "{step}"
        );
        assert_eq!(active(&contact), vec![(device(1), cap.k1())], "{step}");
    }
    let record = cap.record(&profile);
    assert_eq!(record.revoked_keys().len(), fillers.len() + 1);
    // Version 21 does not list the fillers, so the plain rebuild cannot give
    // them the `added_at` the joined list holds: the guard keeps it.
    let guard = record
        .reload_guard()
        .expect("the fillers keep their added_at");
    assert_eq!(guard.allowed(), &[(device(1), cap.k1())]);
    assert_eq!(guard.pinned(), []);
    assert!(fillers.iter().all(|key| record.added_at(key) == Some(1)));
}

#[test]
fn a_received_list_over_the_cap_still_stores_its_revocations() {
    let (disk, profile) = Disk::new();
    let cap = Cap::new();
    let (k1, device_five, three) = (cap.k1(), new_key(), new_key());
    // Version 10: devices 1 and 5 and 1 022 revoked keys, the entry cap.
    let (filled, _) = list_with_fillers(&cap, device_five, MAX_DEVICE_ENTRIES - 2);
    cap.accept(&profile, 10, &filled).unwrap();
    // Version 21 revokes device 5 and lists the new device 3: the union passes
    // the cap, so the join takes the tombstone of device 5 and no listed key.
    let mut newer = cap.listing(&[(3, three), (5, device_five)]);
    newer.revoke(&device_five).unwrap();

    let accepted = cap.accept(&profile, 21, &newer).unwrap();

    assert_eq!(
        status(&accepted, &device_five),
        Some(DeviceStatus::Revoked(device(5)))
    );
    for (step, contact) in cap.views(&disk, &profile) {
        assert_eq!(
            status(&contact, &device_five),
            Some(DeviceStatus::Revoked(device(5))),
            "{step}"
        );
        assert_eq!(status(&contact, &three), None, "{step}: device 3");
        assert_eq!(active(&contact), vec![(device(1), k1)], "{step}");
    }
    let record = cap.record(&profile);
    assert!(record.revoked_keys().contains(&(device(5), device_five)));
    let guard = record
        .reload_guard()
        .expect("the plain rebuild does not fit");
    assert_eq!(guard.allowed(), &[(device(1), k1)]);
    assert_eq!(guard.pinned(), []);
}

// R5: a guarded record that is not what this build writes does not load.

/// The record `held` with the list `list` (a version and its signed bytes) and
/// `allowed` and `pinned` pairs as its reload guard: the contents the store
/// accepts as a guard, whatever the list says. No floor, and each pair carries
/// the `added_at` of 1 that its key has in every list of these tests
/// ([`Cap::list`]), so the guard alone decides the load.
fn guarded(
    held: &ContactRecord,
    list: (u64, Vec<u8>),
    allowed: Vec<(DeviceId, DeviceAuthPublicKey)>,
    pinned: Vec<(DeviceId, DeviceAuthPublicKey)>,
) -> ContactRecord {
    let first_listed = allowed
        .iter()
        .chain(&pinned)
        .map(|(_, key)| (*key, 1))
        .collect();
    ContactRecord::new(
        held.identity_pq().clone(),
        SignedRecord::new(
            held.identity_doc().version(),
            held.identity_doc().bytes().to_vec(),
        )
        .unwrap(),
        SignedRecord::new(list.0, list.1).unwrap(),
    )
    .with_reload_guard(allowed, pinned)
    .unwrap()
    .with_checkpoint(0, 0, first_listed)
    .unwrap()
}

/// The list the record `held` holds, as the version and the bytes.
fn list_of(held: &ContactRecord) -> (u64, Vec<u8>) {
    (
        held.device_list().version(),
        held.device_list().bytes().to_vec(),
    )
}

/// Stores `devices` at version 10 in a profile, replaces the record by the one
/// `tampered` builds from it (no guard is held, so the store accepts any
/// shape), and checks that after a restart the contact no longer loads:
/// `ContactMalformed`.
fn does_not_load(
    cap: &Cap,
    devices: &DeviceSet,
    tampered: impl FnOnce(&ContactRecord) -> ContactRecord,
) {
    let (disk, profile) = Disk::new();
    cap.accept(&profile, 10, devices).unwrap();
    let held = cap.record(&profile);
    let replacement = tampered(&held);
    contacts::replace(
        &profile.database,
        &cap.alice.account_id(),
        Some(&held),
        &replacement,
    )
    .unwrap();
    drop(profile);

    let loaded = disk.open().contact(&cap.alice.account_id());

    assert_eq!(
        loaded.err(),
        Some(SdkError::Store(StoreError::Contact(
            ContactError::ContactMalformed
        )))
    );
}

#[test]
fn an_allowed_pair_the_newest_list_does_not_list_under_that_id_does_not_load() {
    let cap = Cap::new();
    let three = new_key();
    let devices = cap.listing(&[(3, three)]);
    // Device 3 under id 4, and a key the list does not hold at all.
    for allowed in [
        vec![(device(1), cap.k1()), (device(4), three)],
        vec![
            (device(1), cap.k1()),
            (device(3), three),
            (device(7), new_key()),
        ],
    ] {
        does_not_load(&cap, &devices, |held| {
            guarded(held, list_of(held), allowed, Vec::new())
        });
    }
}

#[test]
fn a_pin_whose_key_the_newest_list_revokes_does_not_load() {
    let cap = Cap::new();
    let three = new_key();
    let mut revoking = cap.listing(&[(3, three)]);
    revoking.revoke(&three).unwrap();
    let newer = (11, cap.list(11, &revoking));

    // The held contact lists device 3; the replacement is a newer list that
    // revokes it, with device 3 pinned and no revoked key stored.
    does_not_load(&cap, &cap.listing(&[(3, three)]), |held| {
        guarded(
            held,
            newer,
            vec![(device(1), cap.k1())],
            vec![(device(3), three)],
        )
    });
}

#[test]
fn a_guard_whose_two_rebuilds_are_equal_does_not_load() {
    let cap = Cap::new();
    let three = new_key();
    let devices = cap.listing(&[(3, three)]);

    does_not_load(&cap, &devices, |held| {
        guarded(
            held,
            list_of(held),
            vec![(device(1), cap.k1()), (device(3), three)],
            Vec::new(),
        )
    });
}

/// The standby case of the profile: version 10 lists device 1 and the larger
/// key under id 2, the fork version 21 lists device 1 and the smaller key under
/// id 2, and the join keeps the larger key active. Returns the smaller and the
/// larger key; the contact is stored, with no revoked key.
fn standby_case(cap: &Cap, profile: &Profile) -> (DeviceAuthPublicKey, DeviceAuthPublicKey) {
    let (small, large) = two_keys();
    cap.accept(profile, 10, &cap.listing(&[(2, large)]))
        .unwrap();
    let accepted = cap
        .accept(profile, 21, &cap.listing(&[(2, small)]))
        .unwrap();
    assert_eq!(
        status(&accepted, &large),
        Some(DeviceStatus::Active(device(2)))
    );
    assert_eq!(
        status(&accepted, &small),
        Some(DeviceStatus::Standby(device(2)))
    );
    (small, large)
}

#[test]
fn a_guarded_record_with_a_trailing_byte_or_a_key_that_is_not_canonical_does_not_load() {
    let cap = Cap::new();
    for damage in [
        (|record: &mut Vec<u8>| record.push(0)) as fn(&mut Vec<u8>),
        // The record ends with the last pinned pair: the 33-byte key, whose
        // first byte is the key type, and its 8-byte `added_at`.
        |record| {
            let type_byte_at = record.len() - 8 - 33;
            record[type_byte_at] = 0;
        },
    ] {
        let (disk, profile) = Disk::new();
        standby_case(&cap, &profile);
        assert!(cap.record(&profile).reload_guard().is_some());
        damage_stored_record(&profile, damage);
        drop(profile);

        let loaded = disk.open().contact(&cap.alice.account_id());

        assert_eq!(
            loaded.err(),
            Some(SdkError::Store(StoreError::Contact(
                ContactError::ContactMalformed
            )))
        );
    }
}

// R6.

#[test]
fn a_standby_key_listed_alone_by_a_newer_list_is_not_active_after_a_restart() {
    let (disk, profile) = Disk::new();
    let cap = Cap::new();
    let k1 = cap.k1();
    // No revocation anywhere: the revoked set of the record is empty.
    let (small, large) = standby_case(&cap, &profile);
    assert_eq!(cap.record(&profile).revoked_keys(), []);

    for (step, contact) in cap.views(&disk, &profile) {
        assert_eq!(active(&contact), vec![(device(1), k1)], "{step}: v21");
        assert!(
            !is_active(&contact, &small) && !is_active(&contact, &large),
            "{step}: v21"
        );
    }
    // Versions 22 and 23 list the smaller key alone under id 2 again: it stays
    // out, on the accept and on every reread.
    for version in [22, 23] {
        let accepted = cap
            .accept(&profile, version, &cap.listing(&[(2, small)]))
            .unwrap();
        assert!(!is_active(&accepted, &small), "v{version}");
        assert_eq!(
            accepted.device_list().devices().active_key(device(2)),
            None,
            "v{version}"
        );
        for (step, contact) in cap.views(&disk, &profile) {
            assert_eq!(
                active(&contact),
                vec![(device(1), k1)],
                "{step}: v{version}"
            );
        }
    }
    // The owner merge lists both: the larger key holds id 2 again.
    let merged = cap
        .listing(&[(2, large)])
        .merge(&{
            let mut only_small = DeviceSet::new();
            only_small.add(device(2), small).unwrap();
            only_small
        })
        .unwrap();
    cap.accept(&profile, 24, &merged).unwrap();
    for (step, contact) in cap.views(&disk, &profile) {
        assert_eq!(
            status(&contact, &large),
            Some(DeviceStatus::Active(device(2))),
            "{step}"
        );
        assert_eq!(
            status(&contact, &small),
            Some(DeviceStatus::Standby(device(2))),
            "{step}"
        );
    }
}

// R7, R11 and R13.

/// The case of a key listed under another id: version 10 lists device 1 and M
/// under id 5, the fork version 11 lists Q (smaller than M) under id 5, and
/// version 21 lists M under id 7. Returns Q and M; the contact holds both as
/// pins after version 21.
fn other_id_case(cap: &Cap, profile: &Profile) -> (DeviceAuthPublicKey, DeviceAuthPublicKey) {
    let (key_q, key_m) = two_keys();
    cap.accept(profile, 10, &cap.listing(&[(5, key_m)]))
        .unwrap();
    let forked = cap
        .accept(profile, 11, &cap.listing(&[(5, key_q)]))
        .unwrap();
    assert_eq!(
        status(&forked, &key_m),
        Some(DeviceStatus::Active(device(5)))
    );
    assert_eq!(
        status(&forked, &key_q),
        Some(DeviceStatus::Standby(device(5)))
    );
    cap.accept(profile, 21, &cap.listing(&[(7, key_m)]))
        .unwrap();
    (key_q, key_m)
}

/// The owner merge of device 1 with M and Q under id 5: M holds the id, Q is
/// standby.
fn merged_under_id_five(
    cap: &Cap,
    key_q: DeviceAuthPublicKey,
    key_m: DeviceAuthPublicKey,
) -> DeviceSet {
    let mut only_q = DeviceSet::new();
    only_q.add(device(5), key_q).unwrap();
    cap.listing(&[(5, key_m)]).merge(&only_q).unwrap()
}

#[test]
fn a_key_listed_under_another_id_is_not_active_after_a_restart() {
    let (disk, profile) = Disk::new();
    let cap = Cap::new();
    let (key_q, key_m) = other_id_case(&cap, &profile);

    // Version 22 lists M under id 7 and Q under id 5.
    let accepted = cap
        .accept(&profile, 22, &cap.listing(&[(7, key_m), (5, key_q)]))
        .unwrap();

    let mut views = cap.views(&disk, &profile).to_vec();
    views.push(("accept", accepted));
    for (step, contact) in views {
        assert!(!is_active(&contact, &key_m), "{step}: M");
        assert!(!is_active(&contact, &key_q), "{step}: Q");
        let devices = contact.device_list().devices();
        assert_eq!(devices.active_key(device(5)), None, "{step}: id 5");
        assert_eq!(devices.active_key(device(7)), None, "{step}: id 7");
        assert_eq!(active(&contact), vec![(device(1), cap.k1())], "{step}");
    }

    // A list that lists M under id 5 again lifts both pins.
    cap.accept(&profile, 23, &merged_under_id_five(&cap, key_q, key_m))
        .unwrap();
    for (step, contact) in cap.views(&disk, &profile) {
        assert_eq!(
            status(&contact, &key_m),
            Some(DeviceStatus::Active(device(5))),
            "{step}"
        );
        assert_eq!(
            status(&contact, &key_q),
            Some(DeviceStatus::Standby(device(5))),
            "{step}"
        );
    }
}

#[test]
fn a_key_pinned_by_a_reload_and_listed_again_is_counted_once() {
    let (disk, profile) = Disk::new();
    let cap = Cap::new();
    let (key_q, key_m) = other_id_case(&cap, &profile);
    // Device 1, M and Q: three entries, two of them pins.
    let before = held(&profile, &cap.alice).device_list().held_entry_count();
    assert_eq!(before, 3);
    assert_eq!(cap.pinned(&profile).len(), 2);

    // The lift at the same id: M is active again and in the allowed pairs.
    let lifted = cap
        .accept(&profile, 23, &merged_under_id_five(&cap, key_q, key_m))
        .unwrap();

    assert_eq!(lifted.device_list().held_entry_count(), before);
    for (step, contact) in cap.views(&disk, &profile) {
        assert_eq!(contact.device_list().held_entry_count(), before, "{step}");
    }
    let record = cap.record(&profile);
    let guard = record.reload_guard().expect("the standby key stays pinned");
    assert!(guard.allowed().contains(&(device(5), key_m)));
    assert_eq!(guard.pinned(), &[(device(5), key_q)]);
}

#[test]
fn the_next_version_revokes_k1_while_a_lifted_key_stays_listed() {
    let (disk, profile) = Disk::new();
    let cap = Cap::new();
    let (key_q, key_m) = other_id_case(&cap, &profile);
    cap.accept(&profile, 23, &merged_under_id_five(&cap, key_q, key_m))
        .unwrap();
    let mut revoking_k1 = merged_under_id_five(&cap, key_q, key_m);
    revoking_k1.revoke(&cap.k1()).unwrap();

    cap.accept(&profile, 24, &revoking_k1).unwrap();

    for (step, contact) in cap.views(&disk, &profile) {
        assert_eq!(
            status(&contact, &cap.k1()),
            Some(DeviceStatus::Revoked(device(1))),
            "{step}"
        );
        assert!(!is_active(&contact, &cap.k1()), "{step}");
        assert_eq!(
            status(&contact, &key_m),
            Some(DeviceStatus::Active(device(5))),
            "{step}"
        );
    }
    assert!(
        cap.record(&profile)
            .revoked_keys()
            .contains(&(device(1), cap.k1()))
    );
}

// R8, R9, R10: a reload frees no room.

#[test]
fn a_tombstone_dropped_at_the_cap_stays_unusable_after_a_restart() {
    let (disk, profile) = Disk::new();
    let cap = Cap::new();
    let (k1, device_five, tombstone) = (cap.k1(), new_key(), new_key());
    // Version 10: devices 1 and 5 and 1 022 revoked keys, the entry cap.
    let (filled, fillers) = list_with_fillers(&cap, device_five, MAX_DEVICE_ENTRIES - 2);
    cap.accept(&profile, 10, &filled).unwrap();
    // Version 20 lists 1 021 of the revoked keys and revokes X: 1 024 entries,
    // whose union with the held ones passes the cap, so X is dropped.
    let (mut relisting, _) = list_with_fillers(&cap, device_five, 0);
    for key in &fillers[..MAX_DEVICE_ENTRIES - 3] {
        relisting.add(device(2), *key).unwrap();
        relisting.revoke(key).unwrap();
    }
    relisting.add(device(3), tombstone).unwrap();
    relisting.revoke(&tombstone).unwrap();
    cap.accept(&profile, 20, &relisting).unwrap();
    // Version 21 lists device 1 only: it omits device 5 and X.
    cap.accept(&profile, 21, &cap.alice.first_devices())
        .unwrap();
    // A later list from a fork device lists X live under id 7.
    let later = cap
        .accept(&profile, 22, &cap.listing(&[(7, tombstone)]))
        .unwrap();

    assert!(!is_active(&later, &tombstone));
    for (step, contact) in cap.views(&disk, &profile) {
        assert!(!is_active(&contact, &tombstone), "{step}: X");
        assert_eq!(
            contact.device_list().held_entry_count(),
            MAX_DEVICE_ENTRIES,
            "{step}"
        );
        assert_eq!(active(&contact), vec![(device(1), k1)], "{step}");
    }
    assert_eq!(cap.pinned(&profile), vec![(device(5), device_five)]);
}

#[test]
fn a_restart_frees_no_room_for_a_new_device() {
    let (disk, profile) = Disk::new();
    let cap = Cap::new();
    let (k1, device_five, new_device) = (cap.k1(), new_key(), new_key());
    // Version 10: devices 1 and 5 and 1 022 revoked keys, the entry cap.
    let (filled, _) = list_with_fillers(&cap, device_five, MAX_DEVICE_ENTRIES - 2);
    cap.accept(&profile, 10, &filled).unwrap();
    // Version 21 omits device 5, which the join keeps, so it holds the cap.
    let omitted = cap
        .accept(&profile, 21, &cap.alice.first_devices())
        .unwrap();
    let before = omitted.device_list().held_entry_count();
    assert_eq!(before, MAX_DEVICE_ENTRIES);
    for (step, contact) in cap.views(&disk, &profile) {
        assert_eq!(contact.device_list().held_entry_count(), before, "{step}");
    }

    // Version 22 adds device 3: without the pin of device 5 there would be room.
    let added = cap
        .accept(&profile, 22, &cap.listing(&[(3, new_device)]))
        .unwrap();

    assert!(!is_active(&added, &new_device));
    for (step, contact) in cap.views(&disk, &profile) {
        assert!(!is_active(&contact, &new_device), "{step}");
        assert_eq!(active(&contact), vec![(device(1), k1)], "{step}");
    }
    assert_eq!(cap.pinned(&profile), vec![(device(5), device_five)]);
}

#[test]
fn a_contact_holding_pins_takes_a_newer_list_whose_union_with_them_fits() {
    let (disk, profile) = Disk::new();
    let cap = Cap::new();
    let (k1, device_five, new_device) = (cap.k1(), new_key(), new_key());
    cap.accept(&profile, 10, &cap.listing(&[(5, device_five)]))
        .unwrap();
    cap.accept(&profile, 21, &cap.alice.first_devices())
        .unwrap();

    let added = cap
        .accept(&profile, 22, &cap.listing(&[(3, new_device)]))
        .unwrap();

    assert!(is_active(&added, &new_device));
    for (step, contact) in cap.views(&disk, &profile) {
        assert!(is_active(&contact, &new_device), "{step}");
        assert!(
            !is_active(&contact, &device_five),
            "{step}: device 5 is pinned"
        );
        assert_eq!(
            active(&contact),
            vec![(device(1), k1), (device(3), new_device)],
            "{step}"
        );
    }
    assert_eq!(cap.pinned(&profile), vec![(device(5), device_five)]);
}

// R12: a standby key that stays listed does not make the pins grow.

#[test]
fn a_standby_key_listed_by_three_list_versions_is_counted_once_and_never_active() {
    let (disk, profile) = Disk::new();
    let cap = Cap::new();
    let (standby, larger) = two_keys();
    let all_three = {
        let mut only_standby = DeviceSet::new();
        only_standby.add(device(2), standby).unwrap();
        cap.listing(&[(2, larger)]).merge(&only_standby).unwrap()
    };
    let first = cap.accept(&profile, 20, &all_three).unwrap();
    let count = first.device_list().held_entry_count();
    assert_eq!(
        status(&first, &standby),
        Some(DeviceStatus::Standby(device(2)))
    );
    assert_eq!(cap.pinned(&profile), vec![(device(2), standby)]);

    for version in 21..=23 {
        let accepted = cap.accept(&profile, version, &all_three).unwrap();
        assert!(!is_active(&accepted, &standby), "v{version}");
        assert_eq!(
            accepted.device_list().held_entry_count(),
            count,
            "v{version}"
        );
        for (step, contact) in cap.views(&disk, &profile) {
            assert!(!is_active(&contact, &standby), "{step}: v{version}");
            assert_eq!(
                contact.device_list().held_entry_count(),
                count,
                "{step}: v{version}"
            );
        }
        assert_eq!(
            cap.pinned(&profile),
            vec![(device(2), standby)],
            "v{version}"
        );
        assert!(
            cap.record(&profile).reload_guard().is_some(),
            "v{version}: guarded"
        );
    }

    // The next version revokes the larger key: the standby key holds id 2.
    let mut revoking = all_three;
    revoking.revoke(&larger).unwrap();
    cap.accept(&profile, 24, &revoking).unwrap();
    for (step, contact) in cap.views(&disk, &profile) {
        assert_eq!(
            status(&contact, &standby),
            Some(DeviceStatus::Active(device(2))),
            "{step}"
        );
        assert_eq!(
            status(&contact, &larger),
            Some(DeviceStatus::Revoked(device(2))),
            "{step}"
        );
    }
}
