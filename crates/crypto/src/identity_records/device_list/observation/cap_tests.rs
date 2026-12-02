// SPDX-License-Identifier: AGPL-3.0-only
//! The observation step at the 1 024-entry cap (ADR 0027 section 2.6), with
//! real dual-signed lists of up to 1 024 real device keys: a revocation of a
//! held key is always applied and raised, a key the set cannot hold is
//! covered by the single `ObservationFull` notice, and that notice is
//! deduplicated per list version.

use pigeon_proto::identity_records::MAX_DEVICE_ENTRIES;

use super::anchor::OwnDeviceAnchor;
use super::notice::OwnDeviceNotice;
use super::notice::OwnDeviceNoticeKind::{DeviceAdded, ObservationFull, SiblingRemoved};
use super::observed_set::{ObservedKeyState, ObservedSet};
use super::tests::{Owner, Place, key_ordered, raised};
use crate::device_auth::DeviceAuthPublicKey;
use crate::dual_signature::verification_count::{self, NONE, ONE_DUAL_VERIFY};
use crate::mothers::device_auth_public_key;
use crate::mothers::{SignatureHalf, flipped_device_list};
use crate::test_directory::device;

/// An owner whose observed set is `filler + 2` keys: the own key (id 1), a
/// listed sibling (id 2) and `filler` revoked keys (id 3).
struct Full {
    owner: Owner,
    sibling: DeviceAuthPublicKey,
    filler: Vec<DeviceAuthPublicKey>,
    observed: ObservedSet,
}

impl Full {
    fn with_filler(filler_count: usize) -> Self {
        let owner = Owner::new();
        let sibling = device_auth_public_key();
        let filler: Vec<_> = (0..filler_count)
            .map(|_| device_auth_public_key())
            .collect();
        let mut places = vec![(1, owner.own, false), (2, sibling, false)];
        places.extend(filler.iter().map(|key| (3, *key, true)));
        let observed = owner.baseline(&places);
        Self {
            owner,
            sibling,
            filler,
            observed,
        }
    }

    /// At the cap: 1 024 keys.
    fn at_the_cap() -> Self {
        Self::with_filler(MAX_DEVICE_ENTRIES - 2)
    }

    /// A list of `version` that leaves out the first `dropped` filler keys
    /// (so it stays within the list's own cap), revokes the sibling if asked,
    /// and carries `extra`.
    fn list(
        &self,
        version: u64,
        sibling_revoked: bool,
        dropped: usize,
        extra: &[Place],
    ) -> Vec<u8> {
        let mut places = vec![
            (1, self.owner.own, false),
            (2, self.sibling, sibling_revoked),
        ];
        places.extend(self.filler.iter().skip(dropped).map(|key| (3, *key, true)));
        places.extend_from_slice(extra);
        self.owner.list(version, &places)
    }
}

/// The kinds a sequence of lists raises, in arrival order, and the final set.
fn observe_all(
    full: &Full,
    lists: &[&Vec<u8>],
) -> (Vec<super::notice::OwnDeviceNoticeKind>, ObservedSet) {
    let mut observed = full.observed.clone();
    let mut kinds = Vec::new();
    for bytes in lists {
        let transition = full.owner.observe(bytes, &observed);
        kinds.extend(transition.notices().iter().map(OwnDeviceNotice::kind));
        observed = transition.observed().clone();
    }
    (kinds, observed)
}

#[test]
fn at_the_cap_every_arrival_order_raises_each_revocation_of_a_held_key_and_observation_full() {
    // One key of room: which new key the set holds depends on the order, the
    // revocation and `ObservationFull` are raised in every order.
    let full = Full::with_filler(MAX_DEVICE_ENTRIES - 3);
    let (first, second) = (device_auth_public_key(), device_auth_public_key());
    let carries_first = full.list(10, false, 0, &[(4, first, false)]);
    let carries_second_and_revokes = full.list(11, true, 0, &[(5, second, false)]);
    for order in [
        [&carries_first, &carries_second_and_revokes],
        [&carries_second_and_revokes, &carries_first],
    ] {
        let (kinds, observed) = observe_all(&full, &order);
        assert!(kinds.contains(&SiblingRemoved), "{kinds:?}");
        assert!(kinds.contains(&ObservationFull), "{kinds:?}");
        assert_eq!(kinds.iter().filter(|kind| **kind == DeviceAdded).count(), 1);
        assert_eq!(observed.len(), MAX_DEVICE_ENTRIES);
        assert_eq!(
            observed.status(&full.sibling),
            Some((device(2), ObservedKeyState::Revoked))
        );
        assert_ne!(
            observed.status(&first).is_some(),
            observed.status(&second).is_some()
        );
    }
    // Already full: a revocation is applied and raised, the unheld key is
    // covered by `ObservationFull`.
    let full = Full::at_the_cap();
    let unheld = device_auth_public_key();
    let list = full.list(7, true, 1, &[(4, unheld, false)]);
    let transition = full.owner.observe(&list, &full.observed);
    let kinds: Vec<_> = raised(&transition)
        .into_iter()
        .map(|(kind, _)| kind)
        .collect();
    assert_eq!(kinds, vec![SiblingRemoved, ObservationFull]);
    assert_eq!(transition.newly_revoked(), &[(device(2), full.sibling)]);
    assert_eq!(transition.observed().status(&unheld), None);
    assert_eq!(transition.observed().observation_full_version(), Some(7));
}

#[test]
fn at_the_cap_a_replayed_list_with_an_unheld_key_verifies_no_signature_and_raises_nothing() {
    let full = Full::at_the_cap();
    let raising = full.list(11, false, 1, &[(4, device_auth_public_key(), false)]);
    let observed = full
        .owner
        .observe(&raising, &full.observed)
        .observed()
        .clone();
    assert_eq!(observed.observation_full_version(), Some(11));
    let lower = full.list(9, false, 1, &[(5, device_auth_public_key(), false)]);
    let equal = full.list(11, false, 1, &[(5, device_auth_public_key(), false)]);
    let cases = [
        ("replay", raising.clone()),
        (
            "replay, XEdDSA corrupted",
            flipped_device_list(&raising, SignatureHalf::Classical),
        ),
        (
            "replay, ML-DSA corrupted",
            flipped_device_list(&raising, SignatureHalf::PostQuantum),
        ),
        (
            "other unheld key, lower version, corrupted",
            flipped_device_list(&lower, SignatureHalf::Classical),
        ),
        (
            "other unheld key, same version, corrupted",
            flipped_device_list(&equal, SignatureHalf::Classical),
        ),
    ];
    for (case, bytes) in cases {
        verification_count::take();
        let transition = full.owner.observe(&bytes, &observed);
        assert_eq!(verification_count::take(), NONE, "{case}");
        assert!(transition.changes_nothing(), "{case}");
        assert_eq!(transition.notices(), [], "{case}");
    }
}

#[test]
fn at_the_cap_a_higher_version_with_an_unheld_key_raises_observation_full_again() {
    let full = Full::at_the_cap();
    let raising = full.list(11, false, 1, &[(4, device_auth_public_key(), false)]);
    let observed = full
        .owner
        .observe(&raising, &full.observed)
        .observed()
        .clone();
    let higher = full.list(12, false, 1, &[(5, device_auth_public_key(), false)]);
    verification_count::take();
    let transition = full.owner.observe(&higher, &observed);
    assert_eq!(verification_count::take(), ONE_DUAL_VERIFY);
    let kinds: Vec<_> = raised(&transition)
        .into_iter()
        .map(|(kind, _)| kind)
        .collect();
    assert_eq!(kinds, vec![ObservationFull]);
    assert_eq!(transition.observed().observation_full_version(), Some(12));
    assert_eq!(transition.observed().len(), MAX_DEVICE_ENTRIES);
}

#[test]
fn at_the_cap_an_unheld_larger_key_under_the_listing_id_is_covered_by_observation_full_once() {
    let full = Full::at_the_cap();
    // A key the full set cannot hold, larger than the own key, under the
    // listing id 1: no mark could ever be stored for it, so it is covered by
    // `ObservationFull` (deduplicated per version), not by
    // `ThisDeviceDisplaced`.
    let unheld = key_ordered(&full.owner.own, true);
    let list = full.list(7, false, 1, &[(1, unheld, false)]);
    let transition = full.owner.observe(&list, &full.observed);
    let kinds: Vec<_> = raised(&transition)
        .into_iter()
        .map(|(kind, _)| kind)
        .collect();
    assert_eq!(kinds, vec![ObservationFull]);
    assert_eq!(transition.observed().status(&unheld), None);
    verification_count::take();
    let replay = full.owner.observe(
        &flipped_device_list(&list, SignatureHalf::Classical),
        transition.observed(),
    );
    assert_eq!(verification_count::take(), NONE);
    assert!(replay.changes_nothing());
    assert_eq!(replay.notices(), []);
}

#[test]
fn a_forged_activation_list_near_the_cap_raises_observation_full_and_keeps_only_held_tombstones() {
    // The provisioning list holds 1 023 keys; a seed holder's activation list
    // leaves one out and adds a key revoked under the listing id, which the
    // set has no room for once this device's own key is in.
    let owner = Owner::new();
    let existing = device_auth_public_key();
    let filler: Vec<_> = (0..MAX_DEVICE_ENTRIES - 2)
        .map(|_| device_auth_public_key())
        .collect();
    let mut provisioning = vec![(1, existing, false)];
    provisioning.extend(filler.iter().map(|key| (3, *key, true)));
    let unheld = key_ordered(&owner.own, true);
    let mut activation = vec![
        (1, existing, false),
        (2, owner.own, false),
        (2, unheld, true),
    ];
    activation.extend(filler.iter().skip(1).map(|key| (3, *key, true)));
    let transition = owner.activated(&provisioning, &activation);
    let kinds: Vec<_> = raised(&transition)
        .into_iter()
        .map(|(kind, _)| kind)
        .collect();
    assert_eq!(kinds.last(), Some(&ObservationFull));
    let observed = transition.observed();
    assert_eq!(observed.len(), MAX_DEVICE_ENTRIES);
    assert_eq!(
        observed.status(&owner.own),
        Some((device(2), ObservedKeyState::Listed))
    );
    assert_eq!(observed.status(&unheld), None);
    let anchor = transition.anchor();
    assert!(!anchor.baseline_tombstones().contains(&unheld));
    let own_bytes = owner.own.serialize();
    let expected: Vec<DeviceAuthPublicKey> = filler
        .iter()
        .copied()
        .filter(|key| key.serialize() > own_bytes)
        .collect();
    let mut expected = expected;
    expected.sort_by_key(DeviceAuthPublicKey::serialize);
    assert_eq!(anchor.baseline_tombstones(), expected);
    assert_eq!(
        OwnDeviceAnchor::from_bytes(&anchor.to_bytes(), observed).as_ref(),
        Ok(anchor)
    );
}
