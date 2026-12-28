// SPDX-License-Identifier: AGPL-3.0-only
//! Tombstone compaction on the owner side (spec §3.10.4 points 5 and 7.4,
//! row D17 of §3.2.1): the gated signer compacts only for an addition at the
//! cap, under the version of the base of its join; a revocation at the cap
//! never compacts; and an owner device adopts no list that lowers its floor or
//! drops a tombstone its floor does not cover.
//!
//! Real accounts, real device keys and real signatures. A list near the cap
//! is signed here with `dual_sign` over the record's own signed message,
//! because the writer API would need a thousand rounds to reach it; every
//! list the signer under test produces is verified as a receiver does.

// Integration tests are separate crates, so the `allow-*-in-tests` keys of
// `clippy.toml` do not reach their helper functions: a failed setup is a test
// failure, so panicking is the right behaviour here.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use pigeon_core::{
    account::Account,
    error::CoreError,
    own_list::{
        GrantedChange, OwnListChange, PasswordListChange, VerifiedJoin, VerifiedOwnList,
        adoption::{AdoptionVerdict, KeepReason, ThisDevice, decide},
        sign_own_list,
    },
    registration::{FIRST_VERSION, network_ids},
};
use pigeon_crypto::{
    device::DeviceId,
    device_auth::{DeviceAuthKey, DeviceAuthPublicKey},
    dual_signature::dual_sign,
    error::RecordError,
    identity_records::{
        AccountKeys, RecordSigner, device_list::DeviceStatus, identity_doc::VerifiedIdentityDoc,
        listing_grant::ListingGrant,
    },
    registration_id::RegistrationId,
};
use pigeon_proto::identity_records::{
    DEVICE_LIST_DOMAIN, DeviceEntry, DeviceList, DeviceState, IdentityRecordFields,
    MAX_DEVICE_ENTRIES, RecordExtras, RecordSignature, Signed,
};

use crate::support::ALICE_SEED;

/// The version of the near-cap base lists.
const BASE_VERSION: u64 = 1_100;

/// One entry of a hand-signed list: id, key, revoked, `added_at`.
#[derive(Clone, Copy)]
struct Item {
    id: u8,
    key: DeviceAuthPublicKey,
    revoked: bool,
    added_at: u64,
}

/// The account of `ALICE_SEED` with its keys as a receiver reads them, and
/// this device's key, listed under id 1 since v1.
struct Scene {
    account: Account,
    keys: AccountKeys,
    own: DeviceAuthPublicKey,
}

fn new_key() -> DeviceAuthPublicKey {
    DeviceAuthKey::generate_for_tests()
        .unwrap()
        .public_key()
        .unwrap()
}

fn id(number: u8) -> DeviceId {
    DeviceId::new(number).unwrap()
}

impl Scene {
    fn new() -> Self {
        let account = Account::from_seed_bytes(ALICE_SEED, RegistrationId::generate()).unwrap();
        let identity = account.identity().unwrap();
        let identity_pq = account.identity_pq().unwrap();
        let signer = RecordSigner::new(&identity, &identity_pq).unwrap();
        let doc = signer
            .identity_doc(
                FIRST_VERSION,
                network_ids(&[b"public".to_vec()]).unwrap(),
                None,
            )
            .unwrap();
        let keys = VerifiedIdentityDoc::verify(&doc, &account.account_id().unwrap(), None, None)
            .unwrap()
            .keys()
            .clone();
        Self {
            account,
            keys,
            own: new_key(),
        }
    }

    /// A list signed by the account over its own signed message.
    fn list(&self, version: u64, floor: u64, count: u32, items: &[Item]) -> VerifiedOwnList {
        let mut devices: Vec<DeviceEntry> = items
            .iter()
            .map(|item| DeviceEntry {
                auth_public_key: item.key.serialize(),
                device_id: item.id,
                state: if item.revoked {
                    DeviceState::Revoked
                } else {
                    DeviceState::Listed
                },
                added_at: item.added_at,
            })
            .collect();
        devices.sort_by_key(|entry| entry.auth_public_key);
        let fields = DeviceList {
            account_id: *self.account.account_id().unwrap().as_bytes(),
            version,
            floor,
            compacted_count: count,
            devices,
            extras: RecordExtras::empty(),
        };
        let message = fields.signed_message().expect("valid list");
        let identity = self.account.identity().unwrap();
        let identity_pq = self.account.identity_pq().unwrap();
        let signature = dual_sign(
            &identity,
            &identity_pq,
            DEVICE_LIST_DOMAIN,
            &message[DEVICE_LIST_DOMAIN.as_bytes().len()..],
        )
        .unwrap();
        let bytes = Signed {
            fields,
            signature: RecordSignature::new(
                *signature.classical(),
                Box::new(*signature.post_quantum()),
            ),
        }
        .encode()
        .unwrap();
        VerifiedOwnList::verify(bytes, &self.keys).expect("verifies")
    }

    /// A list at [`BASE_VERSION`] at the cap: this device, then `tombstones`
    /// revoked keys with the given `added_at` values, under ids 2 to 127.
    fn at_cap(
        &self,
        floor: u64,
        count: u32,
        tombstones: &[(DeviceAuthPublicKey, u64)],
    ) -> VerifiedOwnList {
        assert_eq!(tombstones.len() + 1, MAX_DEVICE_ENTRIES);
        let mut items = vec![self.own_item()];
        items.extend(
            tombstones
                .iter()
                .enumerate()
                .map(|(index, (key, added_at))| Item {
                    id: 2 + u8::try_from(index % 126).expect("small"),
                    key: *key,
                    revoked: true,
                    added_at: *added_at,
                }),
        );
        self.list(BASE_VERSION, floor, count, &items)
    }

    const fn own_item(&self) -> Item {
        Item {
            id: 1,
            key: self.own,
            revoked: false,
            added_at: 1,
        }
    }

    fn sign(
        &self,
        lists: &[&VerifiedOwnList],
        change: OwnListChange,
    ) -> Result<VerifiedOwnList, CoreError> {
        let join = VerifiedJoin::of(&self.account.account_id().unwrap(), lists)?;
        let unit = ListingGrant::for_tests(&self.account.identity()?.public_key()?)
            .take()
            .unwrap();
        let change = PasswordListChange::try_from(change).expect("a change of a password grant");
        let granted = GrantedChange::Password(change, unit);
        let signed = sign_own_list(&self.account, &join, &[], granted)?;
        let kept = signed.into_intended().without_exemption();
        Ok(VerifiedOwnList::verify(kept.into_bytes(), &self.keys)
            .expect("the signed list verifies"))
    }

    fn this_device(&self) -> ThisDevice {
        ThisDevice::new(self.own, id(1))
    }
}

/// `count` fresh keys, the i-th first listed at `added_at(i)`.
fn tombstones(count: usize, added_at: impl Fn(u64) -> u64) -> Vec<(DeviceAuthPublicKey, u64)> {
    (1..=u64::try_from(count).unwrap())
        .map(|index| (new_key(), added_at(index)))
        .collect()
}

fn is_active(list: &VerifiedOwnList, key: &DeviceAuthPublicKey) -> bool {
    matches!(list.devices().status(key), Some(DeviceStatus::Active(_)))
}

/// Spec §3.10.4 point 7.4: at the cap the addition compacts; the floor is the
/// base version, every tombstone below it is dropped and counted, and every
/// dropped key stays revoked by the floor.
#[test]
fn an_addition_at_the_cap_compacts_with_the_base_version_as_floor() {
    let scene = Scene::new();
    let dropped = tombstones(MAX_DEVICE_ENTRIES - 1, |index| index);
    let base = scene.at_cap(0, 0, &dropped);
    let linked = new_key();
    let signed = scene
        .sign(&[&base], OwnListChange::ListLinked(linked))
        .expect("compacts");
    assert_eq!(signed.version(), BASE_VERSION + 1);
    assert_eq!(signed.devices().floor(), BASE_VERSION);
    assert_eq!(signed.devices().compacted_count(), 1_023);
    assert!(is_active(&signed, &linked));
    assert!(is_active(&signed, &scene.own));
    assert_eq!(signed.devices().added_at(&linked), Some(BASE_VERSION + 1));
    assert_eq!(signed.devices().added_at(&scene.own), Some(1));
    for (key, added_at) in &dropped {
        assert_eq!(signed.devices().status(key), None, "dropped");
        assert!(
            signed.devices().revokes(key, *added_at),
            "revoked by the floor"
        );
    }
}

/// Spec §3.10.4 point 7.4: a second compaction raises the floor to the new
/// base and adds what it drops to the count; a tombstone at or above the
/// floor stays.
#[test]
fn a_second_compaction_raises_the_floor_and_adds_to_the_count() {
    let scene = Scene::new();
    // Floor 500 after 400 earlier drops; one tombstone at the base version
    // cannot be dropped.
    let mut kept = tombstones(MAX_DEVICE_ENTRIES - 2, |index| 500 + index % 600);
    kept.push((new_key(), BASE_VERSION));
    let base = scene.at_cap(500, 400, &kept);
    let signed = scene
        .sign(&[&base], OwnListChange::ListLinked(new_key()))
        .expect("compacts");
    assert_eq!(signed.devices().floor(), BASE_VERSION);
    assert_eq!(signed.devices().compacted_count(), 400 + 1_022);
    let (at_base, _) = kept.last().unwrap();
    assert!(matches!(
        signed.devices().status(at_base),
        Some(DeviceStatus::Revoked(_))
    ));
}

/// Spec §3.10.4 point 7.4: nothing can be dropped, or the count would pass
/// `u32::MAX`: the addition is refused as at the cap before.
#[test]
fn an_addition_at_the_cap_is_refused_when_nothing_can_be_dropped() {
    let scene = Scene::new();
    let at_base = scene.at_cap(0, 0, &tombstones(MAX_DEVICE_ENTRIES - 1, |_| BASE_VERSION));
    assert!(matches!(
        scene.sign(&[&at_base], OwnListChange::ListLinked(new_key())),
        Err(CoreError::Record(RecordError::DeviceListFull))
    ));

    let counted_out = scene.at_cap(50, u32::MAX, &tombstones(MAX_DEVICE_ENTRIES - 1, |_| 60));
    assert!(matches!(
        scene.sign(&[&counted_out], OwnListChange::ListLinked(new_key())),
        Err(CoreError::Record(RecordError::DeviceListFull))
    ));
}

/// Spec §3.10.4 points 5 and 7.4: a revocation at the cap adds no entry and
/// never compacts.
#[test]
fn a_revocation_at_the_cap_never_compacts() {
    let scene = Scene::new();
    let other = new_key();
    let mut items = vec![
        scene.own_item(),
        Item {
            id: 2,
            key: other,
            revoked: false,
            added_at: 2,
        },
    ];
    let entries = tombstones(MAX_DEVICE_ENTRIES - 2, |index| index);
    items.extend(
        entries
            .into_iter()
            .enumerate()
            .map(|(index, (key, added_at))| Item {
                id: 3 + u8::try_from(index % 125).expect("small"),
                key,
                revoked: true,
                added_at,
            }),
    );
    let base = scene.list(BASE_VERSION, 0, 0, &items);
    let signed = scene
        .sign(&[&base], OwnListChange::RevokeChosen(other))
        .expect("revokes");
    assert_eq!(signed.devices().floor(), 0);
    assert_eq!(signed.devices().compacted_count(), 0);
    assert_eq!(
        signed.devices().status(&other),
        Some(DeviceStatus::Revoked(id(2)))
    );
    assert!(matches!(
        signed.devices().status(&items[2].key),
        Some(DeviceStatus::Revoked(_))
    ));
}

/// Spec §3.10.4 point 7 (the reason, ADR 0011 §2.6.1): an account that
/// revokes more than 1 024 devices over its life still links and revokes;
/// every list verifies and every key it ever revoked stays revoked.
#[test]
fn a_list_that_revokes_more_than_1024_devices_over_its_life_stays_valid_after_compaction() {
    let scene = Scene::new();
    let mut revoked = tombstones(MAX_DEVICE_ENTRIES - 1, |index| index);
    let mut held = scene.at_cap(0, 0, &revoked);
    for _ in 0..10 {
        let linked = new_key();
        let listed = scene
            .sign(&[&held], OwnListChange::ListLinked(linked))
            .expect("links");
        let added_at = listed.devices().added_at(&linked).expect("listed");
        held = scene
            .sign(&[&listed], OwnListChange::RevokeChosen(linked))
            .expect("revokes");
        revoked.push((linked, added_at));
    }
    assert!(revoked.len() > MAX_DEVICE_ENTRIES);
    for (key, added_at) in &revoked {
        assert!(held.devices().revokes(key, *added_at));
        assert!(!is_active(&held, key));
    }
    assert!(is_active(&held, &scene.own));
    assert_eq!(held.devices().floor(), BASE_VERSION);
}

/// Spec §3.10.4 point 7.5 and row D17: an owner device adopts no list whose
/// floor is below the held floor, and none whose count is below the held
/// count (the join, with the larger count, is not the served list).
#[test]
fn a_list_with_a_lower_floor_is_not_adopted_by_an_owner_device() {
    let scene = Scene::new();
    let l = new_key();
    let items = [
        scene.own_item(),
        Item {
            id: 2,
            key: l,
            revoked: false,
            added_at: 3,
        },
    ];
    let held = scene.list(20, 15, 3, &items);
    let lower_floor = scene.list(21, 0, 0, &items);
    assert_eq!(
        decide(&held, &lower_floor, &scene.this_device()),
        AdoptionVerdict::Keep(KeepReason::FloorBelowHeld)
    );
    let lower_count = scene.list(21, 15, 2, &items);
    assert_eq!(
        decide(&held, &lower_count, &scene.this_device()),
        AdoptionVerdict::Keep(KeepReason::NotSuperset)
    );
    let successor = scene.list(21, 15, 3, &items);
    assert_eq!(
        decide(&held, &successor, &scene.this_device()),
        AdoptionVerdict::Adopt
    );
}

/// Spec §3.10.4 points 7.3 and 7.5: a served own list that omits a held
/// tombstone is adopted only when its floor covers the tombstone's
/// `added_at`.
#[test]
fn an_own_list_that_drops_a_tombstone_is_adopted_only_when_its_floor_covers_it() {
    let scene = Scene::new();
    let t = new_key();
    let tombstone = Item {
        id: 3,
        key: t,
        revoked: true,
        added_at: 5,
    };
    let held = scene.list(20, 0, 0, &[scene.own_item(), tombstone]);
    let uncovered = scene.list(21, 0, 0, &[scene.own_item()]);
    assert_eq!(
        decide(&held, &uncovered, &scene.this_device()),
        AdoptionVerdict::Keep(KeepReason::NotSuperset)
    );
    let covered = scene.list(21, 10, 1, &[scene.own_item()]);
    assert_eq!(
        decide(&held, &covered, &scene.this_device()),
        AdoptionVerdict::Adopt
    );
    assert!(covered.devices().revokes(&t, 5));
}
