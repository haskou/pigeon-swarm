// SPDX-License-Identifier: AGPL-3.0-only
//! The fixed anchor of ADR 0027 sections 2.4 and 2.6 (card C1): the listing
//! id L and the baseline tombstone set T that each baseline constructor
//! fixes, the relink case they exist for, the two windows of a linking, and
//! the strict decode of their stored form. Real dual-signed lists and real
//! keys; "verifies no signature" is read from the thread's signature counter
//! with corrupted copies.

use pigeon_proto::identity_records::MAX_DEVICE_ENTRIES;

use super::anchor::OwnDeviceAnchor;
use super::error::ObservationError;
use super::notice::OwnDeviceNoticeKind::{SiblingRemoved, ThisDeviceDisplaced};
use super::observed_set::ObservedSet;
use super::tests::{Owner, about, key_ordered, raised};
use super::transition::ObservedTransition;
use crate::device_auth::DeviceAuthPublicKey;
use crate::dual_signature::verification_count::{self, NONE, ONE_DUAL_VERIFY};
use crate::mothers::device_auth_public_key;
use crate::mothers::{SignatureHalf, flipped_device_list};
use crate::test_directory::{SEED_V2, TestAccount, device};

/// The keys of `keys`, in byte order.
fn sorted(keys: &[DeviceAuthPublicKey]) -> Vec<DeviceAuthPublicKey> {
    let mut sorted = keys.to_vec();
    sorted.sort_by_key(DeviceAuthPublicKey::serialize);
    sorted
}

/// A relinked device: the old key `old` (larger than the new key K) was
/// revoked under id 1, so linking step A9 gave K the free id 1 (ADR 0025
/// section 2.8.4). Returns the owner (K is its own key), `old`, a sibling and
/// the observed set after the activation.
fn relinked() -> (Owner, DeviceAuthPublicKey, DeviceAuthPublicKey, ObservedSet) {
    let owner = Owner::new();
    let old = key_ordered(&owner.own, true);
    let sibling = device_auth_public_key();
    let activation = owner.activated(
        &[(1, old, true), (2, sibling, false)],
        &[(1, owner.own, false), (1, old, true), (2, sibling, false)],
    );
    assert_eq!(activation.notices(), []);
    assert_eq!(owner.anchor().listing_id(), device(1));
    assert_eq!(owner.anchor().baseline_tombstones(), vec![old]);
    (owner, old, sibling, activation.observed().clone())
}

/// `bytes` is no evidence: nothing verified, changed or raised.
fn assert_no_evidence(owner: &Owner, bytes: &[u8], observed: &ObservedSet) {
    verification_count::take();
    let transition = owner
        .try_observe(
            &flipped_device_list(bytes, SignatureHalf::Classical),
            observed,
        )
        .expect("no evidence, so no signature looked at");
    assert_eq!(verification_count::take(), NONE);
    assert!(transition.changes_nothing());
    assert_eq!(transition.notices(), []);
}

#[test]
fn an_older_list_with_a_larger_revoked_key_under_the_own_id_raises_no_false_notice() {
    let (owner, old, sibling, observed) = relinked();
    // A lagging node serves a list from before the old key's revocation: it
    // lists the old key under 1 and does not list this device.
    let older = owner.list(1, &[(1, old, false), (2, sibling, false)]);
    assert_no_evidence(&owner, &older, &observed);
}

#[test]
fn a_list_that_lists_this_device_and_revives_a_baseline_tombstoned_key_raises_displaced_once() {
    let (owner, old, sibling, observed) = relinked();
    // A seed holder who kept the old private key lists it again, without its
    // tombstone, next to this device.
    let revived = owner.list(
        5,
        &[(1, owner.own, false), (1, old, false), (2, sibling, false)],
    );
    verification_count::take();
    let transition = owner.observe(&revived, &observed);
    assert_eq!(verification_count::take(), ONE_DUAL_VERIFY);
    assert_eq!(
        raised(&transition),
        vec![about(ThisDeviceDisplaced, 1, old)]
    );
    assert_no_evidence(&owner, &revived, transition.observed());
}

#[test]
fn a_list_that_lists_this_device_and_omits_a_baseline_tombstoned_key_raises_displaced_once() {
    let (owner, old, sibling, observed) = relinked();
    let omitted = owner.list(5, &[(1, owner.own, false), (2, sibling, false)]);
    verification_count::take();
    let transition = owner.observe(&omitted, &observed);
    assert_eq!(verification_count::take(), ONE_DUAL_VERIFY);
    // Shown under its id in the observed set (display only).
    assert_eq!(
        raised(&transition),
        vec![about(ThisDeviceDisplaced, 1, old)]
    );
    assert_no_evidence(&owner, &omitted, transition.observed());
}

#[test]
fn a_revocation_between_provisioning_and_linking_under_the_listing_id_is_in_the_baseline_tombstones()
 {
    let owner = Owner::new();
    let old = key_ordered(&owner.own, true);
    let sibling = device_auth_public_key();
    // Window 1: the provisioning list still lists the old key under 1; the
    // user revokes it during the linking, so A9 gives this device id 1.
    let activation = owner.activated(
        &[(1, old, false), (2, sibling, false)],
        &[(1, owner.own, false), (1, old, true), (2, sibling, false)],
    );
    assert_eq!(raised(&activation), vec![about(SiblingRemoved, 1, old)]);
    assert_eq!(owner.anchor().baseline_tombstones(), vec![old]);
    let before_the_revocation = owner.list(1, &[(1, old, false), (2, sibling, false)]);
    assert_no_evidence(&owner, &before_the_revocation, activation.observed());
}

#[test]
fn a_revocation_between_linking_and_activation_under_another_id_raises_no_notice_on_the_linking_list()
 {
    let owner = Owner::new();
    let (existing, sibling) = (device_auth_public_key(), key_ordered(&owner.own, true));
    // Window 2: A9 lists this device under 3; the sibling under 2 is revoked
    // before the activation.
    let activation = owner.activated(
        &[(1, existing, false), (2, sibling, false)],
        &[
            (1, existing, false),
            (2, sibling, true),
            (3, owner.own, false),
        ],
    );
    assert_eq!(raised(&activation), vec![about(SiblingRemoved, 2, sibling)]);
    assert_eq!(owner.anchor().listing_id(), device(3));
    assert_eq!(owner.anchor().baseline_tombstones(), vec![]);
    let linking_list = owner.list(
        3,
        &[
            (1, existing, false),
            (2, sibling, false),
            (3, owner.own, false),
        ],
    );
    assert_no_evidence(&owner, &linking_list, activation.observed());
}

#[test]
fn the_baseline_tombstone_set_holds_only_revoked_keys_larger_than_the_own_key() {
    let owner = Owner::new();
    let larger = || key_ordered(&owner.own, true);
    let (revoked_larger, listed_larger) = (larger(), larger());
    let revoked_smaller = key_ordered(&owner.own, false);
    let places = [
        (1, owner.own, false),
        (2, revoked_larger, true),
        (3, revoked_smaller, true),
        (4, listed_larger, false),
    ];
    // Account creation: T is empty whatever the first list holds.
    let creation = ObservedTransition::account_creation(&owner.verified(1, &places), &owner.own)
        .expect("creation");
    assert_eq!(creation.anchor().baseline_tombstones(), vec![]);
    // Recovery: the larger keys the baseline revokes, under any id.
    let recovery =
        ObservedTransition::recovery(&owner.verified(1, &places), &owner.own).expect("recovery");
    assert_eq!(
        recovery.anchor().baseline_tombstones(),
        vec![revoked_larger]
    );
    // Activation: the provisioning list's larger tombstones under any id,
    // and the activation list's larger tombstones under L only.
    let (under_listing_id, under_other_id) = (larger(), larger());
    let provisioning = [
        (2, revoked_larger, true),
        (3, revoked_smaller, true),
        (4, listed_larger, false),
    ];
    let activation_list = [
        (2, revoked_larger, true),
        (3, revoked_smaller, true),
        (4, listed_larger, false),
        (5, owner.own, false),
        (5, under_listing_id, true),
        (6, under_other_id, true),
    ];
    let activation = ObservedTransition::activation(
        &owner.verified(2, &provisioning),
        &owner.verified(4, &activation_list),
        &owner.own,
    )
    .expect("activation");
    assert_eq!(activation.anchor().listing_id(), device(5));
    assert_eq!(
        activation.anchor().baseline_tombstones(),
        sorted(&[revoked_larger, under_listing_id])
    );
    for transition in [&creation, &recovery, &activation] {
        let anchor = transition.anchor();
        assert_eq!(
            OwnDeviceAnchor::from_bytes(&anchor.to_bytes(), transition.observed()).as_ref(),
            Ok(anchor)
        );
    }
}

#[test]
fn an_activation_that_does_not_list_the_own_key_or_mixes_accounts_is_refused() {
    let owner = Owner::new();
    let existing = device_auth_public_key();
    let provisioning = owner.verified(2, &[(1, existing, false)]);
    for activation in [
        vec![(1, existing, false)],
        vec![(1, existing, false), (2, owner.own, true)],
    ] {
        assert_eq!(
            ObservedTransition::activation(
                &provisioning,
                &owner.verified(4, &activation),
                &owner.own
            ),
            Err(ObservationError::OwnKeyNotListed)
        );
    }
    let listing = owner.verified(4, &[(1, existing, false), (2, owner.own, false)]);
    assert_eq!(
        ObservedTransition::activation(&owner.verified(2, &[]), &listing, &owner.own),
        Err(ObservationError::EmptyBaseline)
    );
    let stranger = TestAccount::of(SEED_V2);
    let foreign = super::super::VerifiedDeviceList::verify(
        &stranger.device_list(2, &super::tests::set_of(&[(1, existing, false)])),
        &stranger.keys(),
        None,
    )
    .expect("verifies");
    assert_eq!(
        ObservedTransition::activation(&foreign, &listing, &owner.own),
        Err(ObservationError::WrongAccount)
    );
}

#[test]
fn an_activation_with_no_room_for_the_own_key_is_refused() {
    let owner = Owner::new();
    let filler: Vec<_> = (0..MAX_DEVICE_ENTRIES)
        .map(|_| device_auth_public_key())
        .collect();
    let provisioning: Vec<_> = filler.iter().map(|key| (2, *key, true)).collect();
    // The activation list must leave a key out to list this device.
    let mut activation: Vec<_> = filler.iter().skip(1).map(|key| (2, *key, true)).collect();
    activation.push((1, owner.own, false));
    assert_eq!(
        ObservedTransition::activation(
            &owner.verified(2, &provisioning),
            &owner.verified(4, &activation),
            &owner.own
        ),
        Err(ObservationError::OwnKeyNotListed)
    );
}

/// A recovered profile with two keys in T, a listed larger key and a revoked
/// smaller key, and its stored anchor.
struct Stored {
    owner: Owner,
    tombstones: Vec<DeviceAuthPublicKey>,
    listed_larger: DeviceAuthPublicKey,
    revoked_smaller: DeviceAuthPublicKey,
    observed: ObservedSet,
    bytes: Vec<u8>,
}

/// Bytes before the tombstones: format, own key, listing id, count.
const HEADER: usize = 1 + 33 + 1 + 2;
const LISTING_ID_AT: usize = 34;
const COUNT_AT: usize = 35;

impl Stored {
    fn new() -> Self {
        let owner = Owner::new();
        let tombstones = sorted(&[key_ordered(&owner.own, true), key_ordered(&owner.own, true)]);
        let listed_larger = key_ordered(&owner.own, true);
        let revoked_smaller = key_ordered(&owner.own, false);
        let observed = owner.recovered(&[
            (1, owner.own, false),
            (2, tombstones[0], true),
            (3, tombstones[1], true),
            (4, listed_larger, false),
            (5, revoked_smaller, true),
        ]);
        let bytes = owner.anchor().to_bytes();
        Self {
            owner,
            tombstones,
            listed_larger,
            revoked_smaller,
            observed,
            bytes,
        }
    }

    fn read(&self, bytes: &[u8]) -> Result<OwnDeviceAnchor, ObservationError> {
        OwnDeviceAnchor::from_bytes(bytes, &self.observed)
    }

    /// The stored anchor with `tombstones` as T (count and keys).
    fn with_tombstones(&self, tombstones: &[[u8; 33]]) -> Vec<u8> {
        let mut bytes = self.bytes[..COUNT_AT].to_vec();
        let count = u16::try_from(tombstones.len()).expect("fits");
        bytes.extend_from_slice(&count.to_be_bytes());
        for key in tombstones {
            bytes.extend_from_slice(key);
        }
        bytes
    }
}

#[test]
fn an_anchor_without_the_dropped_keys_keeps_every_other_key_of_t() {
    let stored = Stored::new();
    let anchor = stored.owner.anchor();
    let [first, second] = [stored.tombstones[0], stored.tombstones[1]];

    let without_first = anchor.without(|key_bytes| *key_bytes == first.serialize());

    assert_eq!(without_first.baseline_tombstones(), vec![second]);
    assert_eq!(without_first.listing_id(), anchor.listing_id());
    assert_eq!(anchor.without(|_| false), anchor, "nothing dropped");
}

#[test]
fn a_stored_anchor_reads_back_exactly() {
    let stored = Stored::new();
    assert_eq!(stored.bytes.len(), HEADER + 2 * 33);
    assert_eq!(stored.read(&stored.bytes), Ok(stored.owner.anchor()));
    assert_eq!(
        stored.owner.anchor().baseline_tombstones(),
        stored.tombstones
    );
}

#[test]
fn a_stored_anchor_with_another_format_or_a_listing_id_out_of_range_is_refused() {
    let stored = Stored::new();
    let with = |index: usize, value: u8| {
        let mut copy = stored.bytes.clone();
        copy[index] = value;
        copy
    };
    for (case, bytes) in [
        ("format 0x00", with(0, 0x00)),
        ("format 0x02", with(0, 0x02)),
        ("listing id 0", with(LISTING_ID_AT, 0)),
        ("listing id 128", with(LISTING_ID_AT, 128)),
        ("own key type byte", with(1, 0x06)),
        ("own key top bit", with(33, stored.bytes[33] | 0x80)),
    ] {
        assert_eq!(
            stored.read(&bytes),
            Err(ObservationError::InvalidAnchor),
            "{case}"
        );
    }
}

#[test]
fn a_stored_anchor_whose_count_disagrees_with_its_length_or_passes_the_cap_is_refused() {
    let stored = Stored::new();
    let first = stored.tombstones[0].serialize();
    let over_cap = vec![first; MAX_DEVICE_ENTRIES + 1];
    let mut trailing = stored.bytes.clone();
    trailing.push(0);
    let mut count_three = stored.bytes.clone();
    count_three[COUNT_AT + 1] = 3;
    for (case, bytes) in [
        ("over the cap", stored.with_tombstones(&over_cap)),
        ("count above the keys", count_three),
        ("trailing byte", trailing),
        (
            "one byte short",
            stored.bytes[..stored.bytes.len() - 1].to_vec(),
        ),
        ("header only part", stored.bytes[..HEADER - 1].to_vec()),
        ("empty", Vec::new()),
    ] {
        assert_eq!(
            stored.read(&bytes),
            Err(ObservationError::InvalidAnchor),
            "{case}"
        );
    }
}

#[test]
fn a_stored_baseline_tombstone_set_that_is_not_canonical_ascending_larger_and_held_revoked_is_refused()
 {
    let stored = Stored::new();
    let [first, second] = [
        stored.tombstones[0].serialize(),
        stored.tombstones[1].serialize(),
    ];
    let mut not_canonical = second;
    not_canonical[32] |= 0x80;
    let unheld = key_ordered(&stored.tombstones[1], true).serialize();
    for (case, tombstones) in [
        ("descending", vec![second, first]),
        ("twice", vec![first, first]),
        ("not canonical", vec![first, not_canonical]),
        ("the own key", vec![stored.owner.own.serialize(), first]),
        (
            "revoked but smaller than the own key",
            vec![stored.revoked_smaller.serialize(), first],
        ),
        (
            "larger but listed",
            sorted(&[stored.tombstones[0], stored.listed_larger])
                .iter()
                .map(DeviceAuthPublicKey::serialize)
                .collect(),
        ),
        ("not held", vec![first, second, unheld]),
    ] {
        assert_eq!(
            stored.read(&stored.with_tombstones(&tombstones)),
            Err(ObservationError::InvalidAnchor),
            "{case}"
        );
    }
    // A subset of the held tombstones is a valid stored form.
    assert!(stored.read(&stored.with_tombstones(&[second])).is_ok());
}

#[test]
fn a_stored_anchor_that_does_not_match_the_observed_set_marks_is_refused() {
    let stored = Stored::new();
    // Rule (b) at id 6 marks the own key's id set.
    let marked = stored
        .owner
        .observe(
            &stored.owner.list(2, &[(6, stored.owner.own, false)]),
            &stored.observed,
        )
        .observed()
        .clone();
    let with_listing_id = |device_id: u8| {
        let mut copy = stored.bytes.clone();
        copy[LISTING_ID_AT] = device_id;
        copy
    };
    assert_eq!(
        OwnDeviceAnchor::from_bytes(&with_listing_id(6), &marked),
        Err(ObservationError::InvalidAnchor),
        "the listing id in the own key's id set"
    );
    assert!(OwnDeviceAnchor::from_bytes(&with_listing_id(5), &marked).is_ok());
    // A mark on the own key's entry, or on a key smaller than it, is never
    // set by rules (a) and (c).
    let set_bytes = stored.observed.to_bytes();
    let account_id = *stored.observed.account_id();
    for key in [stored.owner.own, stored.revoked_smaller] {
        let index = stored
            .observed
            .keys()
            .iter()
            .position(|(_, held, _)| *held == key)
            .expect("held");
        let mut planted = set_bytes.clone();
        planted[1 + 32 + 8 + 4 + 2 + index * 44 + 35] = 0x01;
        let set = ObservedSet::from_bytes(&planted, &account_id, None).expect("well formed");
        assert_eq!(
            OwnDeviceAnchor::from_bytes(&stored.bytes, &set),
            Err(ObservationError::InvalidAnchor)
        );
    }
    // Another profile's anchor: its own key is not held here.
    let other = Owner::new();
    other.baseline(&[(1, other.own, false)]);
    assert_eq!(
        stored.read(&other.anchor().to_bytes()),
        Err(ObservationError::InvalidAnchor)
    );
}

#[test]
fn a_stored_set_holding_a_revoked_key_below_its_floor_fails_the_anchor() {
    let stored = Stored::new();
    let account_id = *stored.observed.account_id();
    let added_at = |key: &DeviceAuthPublicKey| {
        stored
            .observed
            .entry(&key.serialize())
            .expect("held")
            .added_at
    };
    let under_a_floor = |floor: u64| {
        let mut bytes = stored.observed.to_bytes();
        bytes[1 + 32..1 + 32 + 8].copy_from_slice(&floor.to_be_bytes());
        bytes[1 + 32 + 8..1 + 32 + 12].copy_from_slice(&1_u32.to_be_bytes());
        ObservedSet::from_bytes(&bytes, &account_id, None).expect("well formed")
    };
    let revoked = added_at(&stored.revoked_smaller);
    assert!(
        OwnDeviceAnchor::from_bytes(&stored.bytes, &under_a_floor(revoked)).is_ok(),
        "a revoked key at the floor stays"
    );
    assert_eq!(
        OwnDeviceAnchor::from_bytes(&stored.bytes, &under_a_floor(revoked + 1)),
        Err(ObservationError::InvalidAnchor),
        "the step that raised the floor drops a revoked key below it"
    );
}

#[test]
fn a_listed_key_and_the_own_key_below_the_floor_keep_the_anchor() {
    let owner = Owner::new();
    let listed = device_auth_public_key();
    let observed = owner.recovered(&[(1, owner.own, false), (2, listed, false)]);
    let account_id = *observed.account_id();
    let mut bytes = observed.to_bytes();
    bytes[1 + 32..1 + 32 + 8].copy_from_slice(&5_u64.to_be_bytes());
    bytes[1 + 32 + 8..1 + 32 + 12].copy_from_slice(&1_u32.to_be_bytes());
    let under_the_floor = ObservedSet::from_bytes(&bytes, &account_id, None).expect("well formed");
    assert!(
        under_the_floor
            .entry(&listed.serialize())
            .is_some_and(|entry| entry.added_at < 5)
    );

    let anchor = OwnDeviceAnchor::from_bytes(&owner.anchor().to_bytes(), &under_the_floor);

    assert_eq!(
        anchor,
        Ok(owner.anchor()),
        "only a revoked key below the floor breaks it"
    );
}
