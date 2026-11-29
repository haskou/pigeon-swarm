// SPDX-License-Identifier: AGPL-3.0-only
//! The observation step of ADR 0027 (section 7, card C1), with real
//! dual-signed `DeviceList`s, real device keys and real signature checks; no
//! doubles. "Verifies no signature" is read from the thread's signature
//! counter (`dual_signature::verification_count`) and shown the way a caller
//! sees it: a copy whose signatures are corrupted gets the same answer.

use crate::identity_records::device_list::checkpoint::Checkpoint;
use std::cell::RefCell;

use pigeon_proto::identity_records::{
    DeviceEntry, DeviceList, DeviceState, RecordSignature, Signed,
};

use super::anchor::OwnDeviceAnchor;
use super::error::ObservationError;
use super::intended::{IntendedDeviceList, ListIntent};
use super::notice::OwnDeviceNoticeKind::{
    self, DeviceAdded, DeviceAddedAndRemoved, SiblingRemoved, ThisDeviceDisplaced,
    ThisDeviceRemoved,
};
use super::observed_set::{ObservedKeyState, ObservedSet};
use super::transition::ObservedTransition;
use crate::device_auth::{DeviceAuthKey, DeviceAuthPublicKey};
use crate::dual_signature::verification_count::{self, NONE, ONE_DUAL_VERIFY};
use crate::error::RecordError;
use crate::identity_records::RecordCodec;
use crate::identity_records::device_list::{DeviceSet, VerifiedDeviceList};
use crate::test_directory::{SEED_V1, SEED_V2, TestAccount, device};

/// Where a key stands in a test list: its id and whether it is revoked.
pub(super) type Place = (u8, DeviceAuthPublicKey, bool);

/// A fresh device key.
pub(super) fn new_key() -> DeviceAuthPublicKey {
    DeviceAuthKey::generate_for_tests()
        .expect("key")
        .public_key()
        .expect("public")
}

/// A fresh device key larger (byte order) than `than`, or smaller.
pub(super) fn key_ordered(than: &DeviceAuthPublicKey, larger: bool) -> DeviceAuthPublicKey {
    loop {
        let key = new_key();
        if (key.serialize() > than.serialize()) == larger {
            return key;
        }
    }
}

/// A set with exactly these entries: two listed keys may share an id, as a
/// seed holder can sign (the list's own form allows it).
pub(super) fn set_of(places: &[Place]) -> DeviceSet {
    let entries: Vec<DeviceEntry> = places
        .iter()
        .map(|(device_id, key, revoked)| DeviceEntry {
            auth_public_key: key.serialize(),
            device_id: *device_id,
            state: if *revoked {
                DeviceState::Revoked
            } else {
                DeviceState::Listed
            },
            added_at: 1,
        })
        .collect();
    DeviceSet::from_entries(&entries, Checkpoint::default()).expect("valid entries")
}

pub(super) fn decode(bytes: &[u8]) -> Signed<DeviceList> {
    <DeviceList as RecordCodec>::decode(bytes).expect("decodes")
}

fn encode(signed: &Signed<DeviceList>) -> Vec<u8> {
    <DeviceList as RecordCodec>::encode(signed).expect("encodes")
}

/// The same list with one bit of its `XEdDSA` signature flipped.
pub(super) fn corrupt_classical(bytes: &[u8]) -> Vec<u8> {
    let signed = decode(bytes);
    let mut classical = *signed.signature.classical();
    classical[0] ^= 1;
    let post_quantum = Box::new(*signed.signature.post_quantum());
    encode(&Signed {
        fields: signed.fields,
        signature: RecordSignature::new(classical, post_quantum),
    })
}

/// The same list with one bit of its ML-DSA-87 signature flipped.
pub(super) fn corrupt_post_quantum(bytes: &[u8]) -> Vec<u8> {
    let signed = decode(bytes);
    let mut post_quantum = Box::new(*signed.signature.post_quantum());
    post_quantum[0] ^= 1;
    encode(&Signed {
        fields: signed.fields,
        signature: RecordSignature::new(*signed.signature.classical(), post_quantum),
    })
}

/// The owner's account, this device's own key and the anchor its profile
/// fixed at its baseline (as the store keeps it with the observed set).
pub(super) struct Owner {
    pub(super) account: TestAccount,
    pub(super) own: DeviceAuthPublicKey,
    anchor: RefCell<Option<OwnDeviceAnchor>>,
}

impl Owner {
    pub(super) fn new() -> Self {
        Self::with_own_key(new_key())
    }

    pub(super) fn with_own_key(own: DeviceAuthPublicKey) -> Self {
        Self {
            account: TestAccount::of(SEED_V1),
            own,
            anchor: RefCell::new(None),
        }
    }

    /// The anchor of the last baseline.
    pub(super) fn anchor(&self) -> OwnDeviceAnchor {
        self.anchor.borrow().clone().expect("a baseline was taken")
    }

    /// Keeps the anchor of a baseline transition and returns its set.
    pub(super) fn keep(&self, transition: &ObservedTransition) -> ObservedSet {
        self.anchor.replace(Some(transition.anchor().clone()));
        transition.observed().clone()
    }

    /// A list of `version` with `places`, signed by the account.
    pub(super) fn list(&self, version: u64, places: &[Place]) -> Vec<u8> {
        self.account.device_list(version, &set_of(places))
    }

    /// The list verified, as the keep or a path that already verified has it.
    pub(super) fn verified(&self, version: u64, places: &[Place]) -> VerifiedDeviceList {
        VerifiedDeviceList::verify(&self.list(version, places), &self.account.keys(), None)
            .expect("verifies")
    }

    /// A list of `version` with `places`, signed by the account for a gated
    /// operation with `intent` (the keep's carrier).
    pub(super) fn kept(
        &self,
        version: u64,
        places: &[Place],
        intent: &ListIntent<'_>,
    ) -> IntendedDeviceList {
        self.account
            .signer()
            .device_list_with_intent(version, &set_of(places), intent, &[])
            .expect("signed with its intent")
    }

    /// The observed set of a profile whose first list was `places` at
    /// version 1 (the account creation constructor: L is the own key's id,
    /// T is empty).
    pub(super) fn baseline(&self, places: &[Place]) -> ObservedSet {
        let transition = ObservedTransition::account_creation(&self.verified(1, places), &self.own)
            .expect("baseline");
        self.keep(&transition)
    }

    /// The observed set of a profile recovered from the seed with `places`
    /// at version 1 as its baseline (T is the revoked keys larger than the
    /// own key).
    pub(super) fn recovered(&self, places: &[Place]) -> ObservedSet {
        let transition =
            ObservedTransition::recovery(&self.verified(1, places), &self.own).expect("baseline");
        self.keep(&transition)
    }

    /// The activation of a newly linked device: the provisioning list at
    /// version 2, then the activation list at version 4.
    pub(super) fn activated(
        &self,
        provisioning: &[Place],
        activation: &[Place],
    ) -> ObservedTransition {
        let transition = ObservedTransition::activation(
            &self.verified(2, provisioning),
            &self.verified(4, activation),
            &self.own,
        )
        .expect("activated");
        self.keep(&transition);
        transition
    }

    /// The observation step for a received list.
    pub(super) fn observe(&self, bytes: &[u8], observed: &ObservedSet) -> ObservedTransition {
        self.try_observe(bytes, observed).expect("observed")
    }

    /// The observation step for a received list, with its error.
    pub(super) fn try_observe(
        &self,
        bytes: &[u8],
        observed: &ObservedSet,
    ) -> Result<ObservedTransition, ObservationError> {
        ObservedTransition::observe_received(bytes, &self.account.keys(), observed, &self.anchor())
    }
}

/// The notices of a transition as (kind, id, key).
pub(super) fn raised(
    transition: &ObservedTransition,
) -> Vec<(OwnDeviceNoticeKind, Option<(u8, DeviceAuthPublicKey)>)> {
    transition
        .notices()
        .iter()
        .map(|notice| {
            (
                notice.kind(),
                notice.key().map(|(device_id, key)| (device_id.get(), key)),
            )
        })
        .collect()
}

/// One expected notice about `key` under `device_id`.
pub(super) fn about(
    kind: OwnDeviceNoticeKind,
    device_id: u8,
    key: DeviceAuthPublicKey,
) -> (OwnDeviceNoticeKind, Option<(u8, DeviceAuthPublicKey)>) {
    (kind, Some((device_id, key)))
}

#[test]
fn a_key_another_device_added_raises_device_added() {
    let owner = Owner::new();
    let sibling = new_key();
    let observed = owner.baseline(&[(1, owner.own, false), (2, sibling, false)]);
    let added = new_key();
    let list = owner.list(
        2,
        &[
            (1, owner.own, false),
            (2, sibling, false),
            (3, added, false),
        ],
    );
    verification_count::take();
    let transition = owner.observe(&list, &observed);
    assert_eq!(verification_count::take(), ONE_DUAL_VERIFY);
    assert_eq!(raised(&transition), vec![about(DeviceAdded, 3, added)]);
    assert_eq!(
        transition.observed().status(&added),
        Some((device(3), ObservedKeyState::Listed))
    );
    assert_eq!(transition.newly_revoked(), []);
    assert_eq!(transition.previous(), &observed);
}

#[test]
fn a_key_this_device_added_through_its_gated_operation_raises_nothing() {
    let owner = Owner::new();
    let observed = owner.baseline(&[(1, owner.own, false)]);
    let reply_key = new_key();
    let places = [(1, owner.own, false), (2, reply_key, false)];
    // The keep of linking step A9: the reply's permanent key, listed.
    let signed = owner.kept(
        2,
        &places,
        &ListIntent {
            listed: Some(&reply_key),
            revoked: &[],
        },
    );
    let kept =
        ObservedTransition::observe_kept(&signed, &observed, &owner.anchor()).expect("observed");
    assert_eq!(kept.notices(), []);
    assert_eq!(
        kept.observed().status(&reply_key),
        Some((device(2), ObservedKeyState::Listed))
    );
    // A node serves the very list back: already observed, nothing to verify.
    let served = owner.list(2, &places);
    verification_count::take();
    let back = owner.observe(&served, kept.observed());
    assert_eq!(verification_count::take(), NONE);
    assert!(back.changes_nothing());
    assert_eq!(back.notices(), []);
}

#[test]
fn a_sibling_revoked_by_another_device_raises_sibling_removed() {
    let owner = Owner::new();
    let sibling = new_key();
    let observed = owner.baseline(&[(1, owner.own, false), (2, sibling, false)]);
    let list = owner.list(2, &[(1, owner.own, false), (2, sibling, true)]);
    let transition = owner.observe(&list, &observed);
    assert_eq!(raised(&transition), vec![about(SiblingRemoved, 2, sibling)]);
    assert_eq!(transition.newly_revoked(), &[(device(2), sibling)]);
    assert_eq!(
        transition.observed().status(&sibling),
        Some((device(2), ObservedKeyState::Revoked))
    );
}

#[test]
fn the_own_key_revoked_raises_this_device_removed() {
    let owner = Owner::new();
    let sibling = new_key();
    let observed = owner.baseline(&[(1, owner.own, false), (2, sibling, false)]);
    let list = owner.list(2, &[(1, owner.own, true), (2, sibling, false)]);
    let transition = owner.observe(&list, &observed);
    assert_eq!(
        raised(&transition),
        vec![about(ThisDeviceRemoved, 1, owner.own)]
    );
    assert_eq!(transition.newly_revoked(), &[(device(1), owner.own)]);
}

#[test]
fn a_larger_key_under_the_own_device_id_raises_this_device_displaced() {
    let owner = Owner::new();
    let observed = owner.baseline(&[(1, owner.own, false)]);
    let larger = key_ordered(&owner.own, true);
    let list = owner.list(2, &[(1, owner.own, false), (1, larger, false)]);
    let transition = owner.observe(&list, &observed);
    assert_eq!(
        raised(&transition),
        vec![
            about(DeviceAdded, 1, larger),
            about(ThisDeviceDisplaced, 1, larger)
        ]
    );
    // A smaller key under the own id does not displace this device.
    let smaller = key_ordered(&owner.own, false);
    let list = owner.list(3, &[(1, owner.own, false), (1, smaller, false)]);
    let transition = owner.observe(&list, &observed);
    assert_eq!(raised(&transition), vec![about(DeviceAdded, 1, smaller)]);
}

#[test]
fn a_key_added_and_revoked_while_offline_raises_device_added_and_removed() {
    let owner = Owner::new();
    let sibling = new_key();
    let observed = owner.baseline(&[(1, owner.own, false), (2, sibling, false)]);
    let hidden = new_key();
    // Many versions later, one fetch brings the key that was added and revoked.
    let list = owner.list(
        9,
        &[
            (1, owner.own, false),
            (2, sibling, false),
            (3, hidden, true),
        ],
    );
    let transition = owner.observe(&list, &observed);
    assert_eq!(
        raised(&transition),
        vec![about(DeviceAddedAndRemoved, 3, hidden)]
    );
    assert_eq!(transition.newly_revoked(), &[(device(3), hidden)]);
}

#[test]
fn a_replayed_or_already_observed_list_raises_nothing_and_verifies_no_signature() {
    let owner = Owner::new();
    let sibling = new_key();
    let first = [(1, owner.own, false), (2, sibling, false)];
    let observed = owner.baseline(&first);
    let added = new_key();
    let second = owner.list(
        2,
        &[(1, owner.own, false), (2, sibling, true), (3, added, false)],
    );
    let observed = owner.observe(&second, &observed).observed().clone();
    let older = owner.list(1, &first);
    // Higher ids, none of them under the own key's listing id.
    let same_keys_higher_ids = owner.list(
        3,
        &[(1, owner.own, false), (4, sibling, true), (5, added, false)],
    );
    let cases = [
        ("replay", second.clone()),
        ("replay, XEdDSA corrupted", corrupt_classical(&second)),
        ("replay, ML-DSA corrupted", corrupt_post_quantum(&second)),
        ("older list already learned", corrupt_classical(&older)),
        (
            "a higher device id alone",
            corrupt_classical(&same_keys_higher_ids),
        ),
    ];
    for (case, bytes) in cases {
        verification_count::take();
        let transition = owner.observe(&bytes, &observed);
        assert_eq!(verification_count::take(), NONE, "{case}");
        assert!(transition.changes_nothing(), "{case}");
        assert_eq!(transition.notices(), [], "{case}");
        assert_eq!(transition.newly_revoked(), [], "{case}");
    }
}

#[test]
fn an_equal_version_fork_addition_is_observed_and_raised() {
    let owner = Owner::new();
    let observed = owner.baseline(&[(1, owner.own, false)]);
    let (ours, theirs) = (new_key(), new_key());
    let held = owner.list(2, &[(1, owner.own, false), (2, ours, false)]);
    let observed = owner.observe(&held, &observed).observed().clone();
    // Same version, other content: the held list would refuse it as a fork,
    // contacts that took it encrypt to its key, so the owner must hear of it.
    let fork = owner.list(2, &[(1, owner.own, false), (2, theirs, false)]);
    verification_count::take();
    let transition = owner.observe(&fork, &observed);
    assert_eq!(verification_count::take(), ONE_DUAL_VERIFY);
    assert_eq!(raised(&transition), vec![about(DeviceAdded, 2, theirs)]);
    // A fork whose signature does not verify teaches nothing.
    let forged = owner.list(2, &[(1, owner.own, false), (3, new_key(), false)]);
    assert_eq!(
        owner.try_observe(&corrupt_post_quantum(&forged), &observed),
        Err(ObservationError::Record(RecordError::InvalidSignature))
    );
}

#[test]
fn the_intended_changes_of_one_operation_raise_nothing_and_nothing_else_is_exempt() {
    let owner = Owner::new();
    let (chosen, offered, other_sibling) = (new_key(), new_key(), new_key());
    let observed = owner.baseline(&[
        (1, owner.own, false),
        (2, chosen, false),
        (3, offered, false),
        (4, other_sibling, false),
    ]);
    let slipped_in = new_key();
    // The user revokes `chosen`; the failure rule revokes `offered`. The list
    // the operation keeps also carries what reconcile absorbed from another
    // device: `other_sibling` revoked and `slipped_in` listed.
    let kept = owner.kept(
        5,
        &[
            (1, owner.own, false),
            (2, chosen, true),
            (3, offered, true),
            (4, other_sibling, true),
            (5, slipped_in, false),
        ],
        &ListIntent {
            listed: None,
            revoked: &[chosen, offered],
        },
    );
    let transition =
        ObservedTransition::observe_kept(&kept, &observed, &owner.anchor()).expect("kept");
    let mut expected = vec![
        about(SiblingRemoved, 4, other_sibling),
        about(DeviceAdded, 5, slipped_in),
    ];
    expected.sort_by_key(|(_, key)| key.map(|(_, key)| key.serialize()));
    assert_eq!(raised(&transition), expected);
    // Every revocation starts the rotation, the intended ones too.
    let mut revoked: Vec<_> = transition
        .newly_revoked()
        .iter()
        .map(|(_, key)| key.serialize())
        .collect();
    revoked.sort_unstable();
    let mut expected_revoked: Vec<_> = [chosen, offered, other_sibling]
        .iter()
        .map(DeviceAuthPublicKey::serialize)
        .collect();
    expected_revoked.sort_unstable();
    assert_eq!(revoked, expected_revoked);
}

#[test]
fn a_list_of_another_account_or_against_another_accounts_set_is_refused() {
    let owner = Owner::new();
    let observed = owner.baseline(&[(1, owner.own, false)]);
    let stranger = TestAccount::of(SEED_V2);
    let foreign = stranger.device_list(2, &set_of(&[(1, new_key(), false)]));
    assert_eq!(
        owner.try_observe(&foreign, &observed),
        Err(ObservationError::Record(RecordError::WrongAccount))
    );
    assert_eq!(
        ObservedTransition::observe_received(
            &foreign,
            &stranger.keys(),
            &observed,
            &owner.anchor(),
        ),
        Err(ObservationError::WrongAccount)
    );
    let foreign_verified =
        VerifiedDeviceList::verify(&foreign, &stranger.keys(), None).expect("verifies");
    assert_eq!(
        ObservedTransition::observe_verified(&foreign_verified, &observed, &owner.anchor(),),
        Err(ObservationError::WrongAccount)
    );
}

#[test]
fn a_baseline_raises_nothing_and_one_that_does_not_list_the_own_key_is_refused() {
    let owner = Owner::new();
    let sibling = new_key();
    let baseline = ObservedTransition::recovery(
        &owner.verified(4, &[(1, owner.own, false), (2, sibling, true)]),
        &owner.own,
    )
    .expect("baseline");
    assert_eq!(baseline.notices(), []);
    assert_eq!(baseline.newly_revoked(), []);
    assert!(baseline.previous().is_empty());
    assert_eq!(baseline.observed().len(), 2);
    assert_eq!(baseline.list_version(), 4);
    assert_eq!(baseline.anchor().listing_id(), device(1));
    for places in [
        vec![],
        vec![(1, sibling, false)],
        vec![(1, owner.own, true), (2, sibling, false)],
    ] {
        let list = owner.verified(1, &places);
        assert_eq!(
            ObservedTransition::account_creation(&list, &owner.own),
            Err(ObservationError::OwnKeyNotListed)
        );
        assert_eq!(
            ObservedTransition::recovery(&list, &owner.own),
            Err(ObservationError::OwnKeyNotListed)
        );
    }
}

#[test]
fn an_observation_with_an_anchor_that_does_not_match_the_set_is_refused() {
    let owner = Owner::new();
    let observed = owner.baseline(&[(1, owner.own, false)]);
    let list = owner.list(2, &[(1, owner.own, false), (2, new_key(), false)]);
    // An empty set (no baseline), and the set of another profile of the
    // account, which does not hold this device's key.
    let other = Owner::new();
    let other_set = other.baseline(&[(1, other.own, false)]);
    for set in [ObservedSet::empty(*observed.account_id()), other_set] {
        assert_eq!(
            owner.try_observe(&list, &set),
            Err(ObservationError::InvalidAnchor)
        );
    }
    assert_eq!(
        ObservedTransition::observe_received(
            &list,
            &owner.account.keys(),
            &observed,
            &other.anchor(),
        ),
        Err(ObservationError::InvalidAnchor)
    );
}

#[test]
fn a_refused_list_names_itself_and_leaves_its_cause_to_the_source() {
    use std::error::Error as _;

    let cause = RecordError::InvalidKey;
    let error = ObservationError::from(cause);
    assert_eq!(error.to_string(), "the device list was refused");
    assert_eq!(
        error.source().map(ToString::to_string),
        Some(cause.to_string())
    );
}
