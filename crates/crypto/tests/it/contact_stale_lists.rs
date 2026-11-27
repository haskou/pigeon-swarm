// SPDX-License-Identifier: AGPL-3.0-only
//! A contact learns the tombstones of a `DeviceList` below the one it holds
//! (ADR 0011 section 2.6, merge list, point 6; the client side of ADR 0014
//! section 2.4), through the public API with real `XEdDSA` and ML-DSA-87 keys,
//! real device keys and real signatures; no doubles. "No signature work" is
//! shown the way a caller sees it: a list whose signatures are corrupted gets
//! the answer it would get if no signature were looked at.
//!
//! The harness plays the client rule of point 6.1: a list above the held
//! version goes to `VerifiedDeviceList::verify` (point 4, join), every other
//! one to `VerifiedDeviceList::learn_from_stale`.

// Integration tests are separate crates, so the `allow-*-in-tests` keys of
// `clippy.toml` do not reach their helper functions: a failed setup
// is a test failure, so panicking is the right behaviour here.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use crate::support;

use std::collections::BTreeSet;

use pigeon_crypto::device::DeviceId;
use pigeon_crypto::device_auth::{DeviceAuthKey, DeviceAuthPublicKey};
use pigeon_crypto::error::RecordError;
use pigeon_crypto::identity::IdentityPrivateKey;
use pigeon_crypto::identity_pq::IdentityPqKey;
use pigeon_crypto::identity_records::device_list::{
    DeviceSet, DeviceStatus, StaleListOutcome, VerifiedDeviceList,
};
use pigeon_crypto::identity_records::{AccountKeys, RecordSigner};
use pigeon_crypto::seed::Seed;
use pigeon_proto::identity_records::{
    DEVICE_AUTH_PUBLIC_KEY_BYTES, DeviceList, DeviceState, MAX_DEVICE_ENTRIES, RecordSignature,
    Signed,
};
use support::{SEED_V1, SEED_V2};

/// An account with real identity keys derived from a seed.
struct Account {
    identity: IdentityPrivateKey,
    identity_pq: IdentityPqKey,
}

impl Account {
    fn of(seed: &[u8; 64]) -> Self {
        let seed = Seed::from_provisioning(seed).expect("canonical test seed");
        Self {
            identity: seed.identity().expect("identity"),
            identity_pq: seed.identity_pq().expect("pq identity"),
        }
    }

    fn signer(&self) -> RecordSigner<'_> {
        RecordSigner::new(&self.identity, &self.identity_pq).expect("signer")
    }

    fn keys(&self) -> AccountKeys {
        self.signer().keys().clone()
    }

    fn list(&self, version: u64, devices: &DeviceSet) -> Vec<u8> {
        self.signer()
            .device_list(version, devices, &[])
            .expect("signed")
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

/// A set built by the owner's own operations: each `(id, key, revoked)` is
/// added and, if revoked, revoked at once (an id whose holder was revoked can
/// be given again).
fn set_of(entries: &[(u8, DeviceAuthPublicKey, bool)]) -> DeviceSet {
    let mut set = DeviceSet::new();
    for (number, key, revoked) in entries {
        set.add(id(*number), *key).expect("free id");
        if *revoked {
            set.revoke(key).expect("listed");
        }
    }
    set
}

fn revoked_keys(list: &VerifiedDeviceList) -> BTreeSet<[u8; 33]> {
    list.devices()
        .revoked()
        .iter()
        .map(DeviceAuthPublicKey::serialize)
        .collect()
}

fn active_keys(list: &VerifiedDeviceList) -> BTreeSet<[u8; 33]> {
    list.devices()
        .active()
        .iter()
        .map(|(_, key)| key.serialize())
        .collect()
}

fn verified(account: &Account, version: u64, devices: &DeviceSet) -> VerifiedDeviceList {
    VerifiedDeviceList::verify(&account.list(version, devices), &account.keys(), None)
        .expect("verifies")
}

fn version_of(bytes: &[u8]) -> u64 {
    Signed::<DeviceList>::decode(bytes)
        .expect("decodes")
        .fields
        .version
}

/// What a contact does with one received list (the step under test, so the
/// planted-bug control can swap it).
type Receive = fn(&Account, &[u8], VerifiedDeviceList) -> VerifiedDeviceList;

/// The client rule of ADR 0011 section 2.6, merge list, point 6.1.
fn receive(account: &Account, bytes: &[u8], held: VerifiedDeviceList) -> VerifiedDeviceList {
    if version_of(bytes) > held.version() {
        return VerifiedDeviceList::verify(bytes, &account.keys(), Some(&held)).expect("newer");
    }
    match VerifiedDeviceList::learn_from_stale(bytes, &account.keys(), &held).expect("genuine") {
        StaleListOutcome::Learned(learned) => learned,
        StaleListOutcome::NothingNew => held,
        StaleListOutcome::NotStale => panic!("a list at or below the held version is not newer"),
    }
}

/// The behaviour before the amendment: `verify` alone, a list it refuses for
/// its version is dropped.
fn receive_dropping_lists_below_the_held_version(
    account: &Account,
    bytes: &[u8],
    held: VerifiedDeviceList,
) -> VerifiedDeviceList {
    VerifiedDeviceList::verify(bytes, &account.keys(), Some(&held)).unwrap_or(held)
}

/// A corrupted copy of the list: one bit of the `XEdDSA` signature flipped.
fn corrupt_classical(bytes: &[u8]) -> Vec<u8> {
    let signed = Signed::<DeviceList>::decode(bytes).expect("decodes");
    let mut classical = *signed.signature.classical();
    classical[0] ^= 1;
    Signed {
        fields: signed.fields,
        signature: RecordSignature::new(classical, Box::new(*signed.signature.post_quantum())),
    }
    .encode()
    .expect("encodes")
}

/// A corrupted copy of the list: one bit of the ML-DSA-87 signature flipped.
fn corrupt_post_quantum(bytes: &[u8]) -> Vec<u8> {
    let signed = Signed::<DeviceList>::decode(bytes).expect("decodes");
    let mut post_quantum = Box::new(*signed.signature.post_quantum());
    post_quantum[0] ^= 1;
    Signed {
        fields: signed.fields,
        signature: RecordSignature::new(*signed.signature.classical(), post_quantum),
    }
    .encode()
    .expect("encodes")
}

/// Devices of the scenarios: `revoked` is listed in the lists that never saw
/// its revocation, so the key is `phone` in the stories of the ADR.
struct Devices {
    laptop: DeviceAuthPublicKey,
    phone: DeviceAuthPublicKey,
    tablet: DeviceAuthPublicKey,
    watch: DeviceAuthPublicKey,
}

impl Devices {
    fn new() -> Self {
        Self {
            laptop: new_key(),
            phone: new_key(),
            tablet: new_key(),
            watch: new_key(),
        }
    }

    /// v6: from an owner device that never saw v4. Phone is still listed.
    fn unmerged(&self) -> DeviceSet {
        set_of(&[(1, self.laptop, false), (2, self.phone, false)])
    }

    /// v4: the phone was revoked on another owner device; the tablet was added.
    fn with_phone_revoked(&self) -> DeviceSet {
        set_of(&[
            (1, self.laptop, false),
            (2, self.phone, true),
            (3, self.tablet, false),
        ])
    }
}

/// ADR 0011 point 6 story: the contact holds v6 and v4, which revokes the
/// phone, arrives late. Returns the status of the phone for the contact.
fn phone_status_after_v6_then_v4(receive: Receive) -> Option<DeviceStatus> {
    let alice = Account::of(SEED_V1);
    let devices = Devices::new();
    let v4 = alice.list(4, &devices.with_phone_revoked());
    let held = verified(&alice, 6, &devices.unmerged());
    receive(&alice, &v4, held).devices().status(&devices.phone)
}

#[test]
fn a_contact_that_holds_v6_learns_the_revocation_of_a_verified_v4() {
    let alice = Account::of(SEED_V1);
    let devices = Devices::new();
    let v4 = alice.list(4, &devices.with_phone_revoked());
    let held = verified(&alice, 6, &devices.unmerged());
    assert_eq!(
        held.active_device(id(2)).map(|device| *device.key()),
        Some(devices.phone),
        "before v4 the phone is the active holder"
    );

    let learned = receive(&alice, &v4, held);

    assert_eq!(
        learned.devices().status(&devices.phone),
        Some(DeviceStatus::Revoked(id(2)))
    );
    assert_eq!(learned.active_device(id(2)), None);
    assert_eq!(
        phone_status_after_v6_then_v4(receive),
        Some(DeviceStatus::Revoked(id(2)))
    );
}

#[test]
fn a_contact_that_holds_v4_joins_v6_with_both_revocations() {
    let alice = Account::of(SEED_V1);
    let devices = Devices::new();
    // v4 revokes the phone and lists the tablet; v6 never saw v4, lists the
    // phone, revokes the tablet and adds the watch.
    let v4 = verified(&alice, 4, &devices.with_phone_revoked());
    let v6 = alice.list(
        6,
        &set_of(&[
            (1, devices.laptop, false),
            (2, devices.phone, false),
            (3, devices.tablet, true),
            (4, devices.watch, false),
        ]),
    );

    let joined = receive(&alice, &v6, v4);

    assert_eq!(joined.version(), 6);
    assert_eq!(
        joined.devices().status(&devices.phone),
        Some(DeviceStatus::Revoked(id(2)))
    );
    assert_eq!(
        joined.devices().status(&devices.tablet),
        Some(DeviceStatus::Revoked(id(3)))
    );
    assert_eq!(
        joined.devices().status(&devices.watch),
        Some(DeviceStatus::Active(id(4)))
    );
}

#[test]
fn both_arrival_orders_give_a_contact_the_same_revoked_keys() {
    let alice = Account::of(SEED_V1);
    let devices = Devices::new();
    // v4 revokes the phone and lists the tablet and the watch; v6 never saw
    // v4, lists the phone and revokes the tablet.
    let v4_set = set_of(&[
        (1, devices.laptop, false),
        (2, devices.phone, true),
        (3, devices.tablet, false),
        (4, devices.watch, false),
    ]);
    let v6_set = set_of(&[
        (1, devices.laptop, false),
        (2, devices.phone, false),
        (3, devices.tablet, true),
    ]);
    let (v4, v6) = (alice.list(4, &v4_set), alice.list(6, &v6_set));

    let v4_then_v6 = receive(&alice, &v6, verified(&alice, 4, &v4_set));
    let v6_then_v4 = receive(&alice, &v4, verified(&alice, 6, &v6_set));

    let expected: BTreeSet<[u8; 33]> = [devices.phone, devices.tablet]
        .iter()
        .map(DeviceAuthPublicKey::serialize)
        .collect();
    assert_eq!(revoked_keys(&v4_then_v6), expected);
    assert_eq!(revoked_keys(&v6_then_v4), expected);
    // The active sets differ only by the addition of the lower list, which the
    // stale step does not take (a delay for a new device, never a revival).
    let watch = BTreeSet::from([devices.watch.serialize()]);
    assert_eq!(
        active_keys(&v4_then_v6)
            .difference(&active_keys(&v6_then_v4))
            .copied()
            .collect::<BTreeSet<_>>(),
        watch
    );
    assert!(active_keys(&v6_then_v4).is_subset(&active_keys(&v4_then_v6)));
}

#[test]
fn a_stale_list_with_no_new_tombstone_teaches_a_contact_nothing_and_verifies_no_signature() {
    let alice = Account::of(SEED_V1);
    let devices = Devices::new();
    let held = verified(&alice, 6, &devices.with_phone_revoked());
    let held_bytes = alice.list(6, &devices.with_phone_revoked());
    // Lists with nothing the contact lacks: a lower one that revokes what the
    // held list already revokes, and one that lists everything.
    let lower = alice.list(
        4,
        &set_of(&[(1, devices.laptop, false), (2, devices.phone, true)]),
    );
    let unrevoking = alice.list(5, &devices.unmerged());
    for (name, bytes) in [
        ("an identical copy of the held version", held_bytes.clone()),
        ("a lower list", lower.clone()),
        ("a lower list that lists a revoked key", unrevoking.clone()),
        ("XEdDSA corrupted", corrupt_classical(&lower)),
        ("ML-DSA corrupted", corrupt_post_quantum(&lower)),
        (
            "both corrupted",
            corrupt_post_quantum(&corrupt_classical(&held_bytes)),
        ),
        (
            "both corrupted, lists a revoked key",
            corrupt_post_quantum(&corrupt_classical(&unrevoking)),
        ),
    ] {
        assert_eq!(
            VerifiedDeviceList::learn_from_stale(&bytes, &alice.keys(), &held),
            Ok(StaleListOutcome::NothingNew),
            "{name}"
        );
    }
    // Contrast: with a new tombstone the same corruption is looked at.
    let held_without = verified(&alice, 6, &devices.unmerged());
    let with_tombstone = alice.list(4, &devices.with_phone_revoked());
    assert_eq!(
        VerifiedDeviceList::learn_from_stale(
            &corrupt_post_quantum(&corrupt_classical(&with_tombstone)),
            &alice.keys(),
            &held_without,
        ),
        Err(RecordError::InvalidSignature)
    );
}

#[test]
fn a_list_already_learned_from_is_nothing_new_the_second_time() {
    let alice = Account::of(SEED_V1);
    let devices = Devices::new();
    let v4 = alice.list(4, &devices.with_phone_revoked());
    let held = verified(&alice, 6, &devices.unmerged());
    let learned = receive(&alice, &v4, held);

    assert_eq!(
        VerifiedDeviceList::learn_from_stale(
            &corrupt_post_quantum(&corrupt_classical(&v4)),
            &alice.keys(),
            &learned,
        ),
        Ok(StaleListOutcome::NothingNew)
    );
}

#[test]
fn a_stale_list_with_a_new_tombstone_and_a_bad_signature_teaches_a_contact_nothing() {
    let alice = Account::of(SEED_V1);
    let bob = Account::of(SEED_V2);
    let devices = Devices::new();
    let held = verified(&alice, 6, &devices.unmerged());
    let genuine = alice.list(4, &devices.with_phone_revoked());

    // The genuine list's own copies with one signature corrupted.
    for (name, bytes) in [
        ("XEdDSA corrupted", corrupt_classical(&genuine)),
        ("ML-DSA corrupted", corrupt_post_quantum(&genuine)),
    ] {
        assert_eq!(
            VerifiedDeviceList::learn_from_stale(&bytes, &alice.keys(), &held),
            Err(RecordError::InvalidSignature),
            "{name}"
        );
    }
    // Another account's keys: the list is not that account's.
    assert_eq!(
        VerifiedDeviceList::learn_from_stale(&genuine, &bob.keys(), &held),
        Err(RecordError::WrongAccount)
    );
    // Another account's signatures under Alice's account id.
    let bobs = bob.list(4, &devices.with_phone_revoked());
    let mut relabelled = Signed::<DeviceList>::decode(&bobs).expect("decodes");
    relabelled.fields.account_id = *alice.keys().account_id().as_bytes();
    assert_eq!(
        VerifiedDeviceList::learn_from_stale(
            &relabelled.encode().expect("encodes"),
            &alice.keys(),
            &held
        ),
        Err(RecordError::InvalidSignature)
    );
    // A held list of another account is refused whatever the list.
    assert_eq!(
        VerifiedDeviceList::learn_from_stale(
            &genuine,
            &alice.keys(),
            &verified(&bob, 6, &devices.unmerged())
        ),
        Err(RecordError::WrongAccount)
    );
    // Nothing was learned from any of them: the genuine list still teaches.
    assert!(matches!(
        VerifiedDeviceList::learn_from_stale(&genuine, &alice.keys(), &held),
        Ok(StaleListOutcome::Learned(_))
    ));
}

#[test]
fn a_stale_list_gives_a_contact_no_addition_no_id_and_no_version() {
    let alice = Account::of(SEED_V1);
    let devices = Devices::new();
    // The held list has the phone under id 3; the stale list lists it under
    // id 2, lists the tablet and the watch, and revokes the phone.
    let held = verified(
        &alice,
        6,
        &set_of(&[(1, devices.laptop, false), (3, devices.phone, false)]),
    );
    let stale = alice.list(
        4,
        &set_of(&[
            (1, devices.laptop, false),
            (2, devices.phone, true),
            (3, devices.tablet, false),
            (4, devices.watch, false),
        ]),
    );

    let learned = receive(&alice, &stale, held.clone());

    assert_eq!(
        learned.version(),
        6,
        "no version of the stale list is taken"
    );
    assert_eq!(
        learned.devices().status(&devices.phone),
        Some(DeviceStatus::Revoked(id(3))),
        "the phone keeps the id the held list gave it"
    );
    assert_eq!(learned.devices().status(&devices.tablet), None);
    assert_eq!(learned.devices().status(&devices.watch), None);
    assert_eq!(
        learned.devices().status(&devices.laptop),
        held.devices().status(&devices.laptop)
    );
    assert_eq!(learned.devices().active(), vec![(id(1), devices.laptop)]);
}

#[test]
fn an_equal_version_fork_that_revokes_a_key_is_learned_by_a_contact() {
    let alice = Account::of(SEED_V1);
    let devices = Devices::new();
    let held = verified(&alice, 5, &devices.unmerged());
    let fork = alice.list(
        5,
        &set_of(&[(1, devices.laptop, false), (2, devices.phone, true)]),
    );

    let learned = receive(&alice, &fork, held);

    assert_eq!(learned.version(), 5);
    assert_eq!(
        learned.devices().status(&devices.phone),
        Some(DeviceStatus::Revoked(id(2)))
    );
}

#[test]
fn an_unknown_key_a_stale_list_revokes_never_becomes_active_for_a_contact() {
    let alice = Account::of(SEED_V1);
    let devices = Devices::new();
    // The held v6 never heard of the tablet; v4 lists it and revokes it, under
    // an id that the laptop holds in v6.
    let held = verified(&alice, 6, &devices.unmerged());
    let stale = alice.list(
        4,
        &set_of(&[(1, devices.tablet, true), (2, devices.phone, false)]),
    );

    let learned = receive(&alice, &stale, held);

    assert_eq!(
        learned.devices().status(&devices.tablet),
        Some(DeviceStatus::Revoked(id(1)))
    );
    assert_eq!(
        learned.active_device(id(1)).map(|device| *device.key()),
        Some(devices.laptop),
        "the tombstone does not displace the holder of the id"
    );
    // A newer list that lists the tablet again, as an owner device that never
    // saw the tombstone would, does not make it active.
    let v7 = alice.list(
        7,
        &set_of(&[(1, devices.laptop, false), (5, devices.tablet, false)]),
    );
    let joined = receive(&alice, &v7, learned);
    assert!(matches!(
        joined.devices().status(&devices.tablet),
        Some(DeviceStatus::Revoked(_))
    ));
    assert!(!active_keys(&joined).contains(&devices.tablet.serialize()));
}

/// The cap: a held list of `MAX_DEVICE_ENTRIES - 2` revoked keys and one
/// active key, then a newer list whose union would pass the cap and which
/// revokes three keys the contact has never seen. There is room for two.
#[test]
fn a_contact_whose_join_would_pass_the_cap_keeps_an_unknown_key_tombstone_it_has_room_for() {
    let alice = Account::of(SEED_V1);
    let pool: Vec<DeviceAuthPublicKey> = (0..MAX_DEVICE_ENTRIES).map(|_| new_key()).collect();
    let held_len = MAX_DEVICE_ENTRIES - 2;
    let history = |range: std::ops::Range<usize>| -> Vec<(u8, DeviceAuthPublicKey, bool)> {
        pool[range].iter().map(|key| (1, *key, true)).collect()
    };
    // Held v1: held_len - 1 revoked keys and the last one active under id 2.
    let mut held_entries = history(0..held_len - 1);
    held_entries.push((2, pool[held_len - 1], false));
    let held = verified(&alice, 1, &set_of(&held_entries));
    assert_eq!(held.devices().revoked().len() + 1, held_len);
    // Received v2: drops the oldest entry, revokes the active key and three
    // unknown keys; the union is one over the cap.
    let unknown = &pool[held_len..];
    assert_eq!(unknown.len(), 2);
    let extra = new_key();
    let mut received_entries = history(1..held_len - 1);
    received_entries.push((2, pool[held_len - 1], true));
    received_entries.extend([unknown[0], unknown[1], extra].map(|key| (1, key, true)));
    let received = alice.list(2, &set_of(&received_entries));

    let joined = receive(&alice, &received, held);

    assert_eq!(joined.version(), 2);
    assert_eq!(joined.devices().revoked().len(), MAX_DEVICE_ENTRIES);
    let mut candidates = [unknown[0], unknown[1], extra];
    candidates.sort_by_key(DeviceAuthPublicKey::serialize);
    for kept in &candidates[..2] {
        assert!(
            matches!(
                joined.devices().status(kept),
                Some(DeviceStatus::Revoked(_))
            ),
            "a tombstone the contact has room for is kept"
        );
    }
    assert_eq!(
        joined.devices().status(&candidates[2]),
        None,
        "the key past the room is dropped, in ascending key order"
    );
    assert_eq!(
        joined.devices().status(&pool[held_len - 1]),
        Some(DeviceStatus::Revoked(id(2)))
    );
    // The reason: a later list that lists a kept key (listed there, as an
    // owner device that never saw the tombstone would) does not activate it.
    let later = alice.list(3, &set_of(&[(7, candidates[0], false)]));
    let after = receive(&alice, &later, joined);
    assert!(matches!(
        after.devices().status(&candidates[0]),
        Some(DeviceStatus::Revoked(_))
    ));
    assert_eq!(after.devices().active(), Vec::new());
}

#[test]
fn a_list_newer_than_the_held_one_is_not_stale() {
    let alice = Account::of(SEED_V1);
    let devices = Devices::new();
    let held = verified(&alice, 4, &devices.unmerged());
    let newer = alice.list(5, &devices.with_phone_revoked());
    assert_eq!(
        VerifiedDeviceList::learn_from_stale(&corrupt_classical(&newer), &alice.keys(), &held),
        Ok(StaleListOutcome::NotStale),
        "no signature is looked at"
    );
}

/// The same list with bit 255 set in a listed device key, so the key still
/// decodes structurally but is not the canonical form of any point. A listed
/// entry is never a tombstone, so the malformed key is the only thing a
/// tombstone-first order would not look at.
fn with_non_canonical_listed_key(bytes: &[u8]) -> Vec<u8> {
    let mut signed = Signed::<DeviceList>::decode(bytes).expect("decodes");
    let entry = signed
        .fields
        .devices
        .iter_mut()
        .find(|entry| entry.state == DeviceState::Listed)
        .expect("the list has a listed device");
    entry.auth_public_key[DEVICE_AUTH_PUBLIC_KEY_BYTES - 1] |= 0x80;
    signed.encode().expect("encodes")
}

/// The wire form and the key forms are checked before the tombstone test: a
/// key that is not canonical is refused whether or not the list would teach
/// anything, and so are bytes that are not the wire form of a list.
#[test]
fn a_stale_list_with_a_non_canonical_key_or_a_broken_wire_form_is_refused() {
    let alice = Account::of(SEED_V1);
    let devices = Devices::new();
    let genuine = alice.list(4, &devices.with_phone_revoked());
    let nothing_new = alice.list(4, &devices.unmerged());
    for (name, held_set, bytes) in [
        (
            "a new tombstone",
            devices.unmerged(),
            with_non_canonical_listed_key(&genuine),
        ),
        (
            "nothing new",
            devices.with_phone_revoked(),
            with_non_canonical_listed_key(&nothing_new),
        ),
    ] {
        let held = verified(&alice, 6, &held_set);
        assert_eq!(
            VerifiedDeviceList::learn_from_stale(&bytes, &alice.keys(), &held),
            Err(RecordError::InvalidKey),
            "{name}"
        );
    }
    let held = verified(&alice, 6, &devices.unmerged());
    let truncated = &genuine[..genuine.len() - 1];
    assert!(VerifiedDeviceList::learn_from_stale(truncated, &alice.keys(), &held).is_err());
}

/// Planted-bug control: a contact that drops the lists below its version (the
/// behaviour before this amendment, `verify` alone) keeps the revoked key
/// active, which fails the first test; the real rule does not.
#[test]
fn planted_bug_a_contact_that_drops_lists_below_its_version_keeps_the_revoked_key_active() {
    let phone_id = id(2);
    assert_eq!(
        phone_status_after_v6_then_v4(receive_dropping_lists_below_the_held_version),
        Some(DeviceStatus::Active(phone_id)),
        "the planted bug leaves the revoked phone active"
    );
    assert_eq!(
        phone_status_after_v6_then_v4(receive),
        Some(DeviceStatus::Revoked(phone_id))
    );
}
