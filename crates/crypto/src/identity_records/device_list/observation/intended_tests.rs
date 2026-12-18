// SPDX-License-Identifier: AGPL-3.0-only
//! ADR 0027 section 2.3: the
//! intended change of a gated operation is minted only by the signature of
//! the list it belongs to, and nothing else carries one. Real dual-signed
//! lists and real device keys; no doubles.

use super::error::ObservationError;
use super::intended::ListIntent;
use super::notice::OwnDeviceNoticeKind::DeviceAdded;
use super::tests::{Owner, about, raised, set_of};
use super::transition::ObservedTransition;
use crate::device_auth::DeviceAuthPublicKey;
use crate::error::RecordError;
use crate::identity_records::device_list::VerifiedDeviceList;
use crate::mothers::device_auth_public_key;
use crate::test_directory::{SEED_V2, TestAccount};

#[test]
fn the_signer_refuses_an_intent_that_its_list_does_not_make() {
    let owner = Owner::new();
    let (listed, revoked, absent) = (
        device_auth_public_key(),
        device_auth_public_key(),
        device_auth_public_key(),
    );
    let devices = set_of(&[
        (1, owner.own, false),
        (2, listed, false),
        (3, revoked, true),
    ]);
    let signer = owner.account.signer();
    let refused = |intent: ListIntent<'_>| {
        signer
            .device_list_with_intent(2, &devices, &intent, &[])
            .map(|_| ())
    };
    // A listing of a key the list revokes, or does not name.
    for key in [&revoked, &absent] {
        assert_eq!(
            refused(ListIntent {
                listed: Some(key),
                revoked: &[],
            }),
            Err(RecordError::UnknownDevice)
        );
    }
    // A revocation of a key the list keeps listed, or does not name.
    for key in [listed, absent] {
        assert_eq!(
            refused(ListIntent {
                listed: None,
                revoked: &[key],
            }),
            Err(RecordError::UnknownDevice)
        );
    }
}

#[test]
fn the_carrier_holds_the_signed_list_and_the_change_its_signer_recorded() {
    let owner = Owner::new();
    let (listed, first, second) = (
        device_auth_public_key(),
        device_auth_public_key(),
        device_auth_public_key(),
    );
    let places = [
        (1, owner.own, false),
        (2, listed, false),
        (3, first, true),
        (4, second, true),
    ];
    let kept = owner.kept(
        7,
        &places,
        &ListIntent {
            listed: Some(&listed),
            revoked: &[second, first],
        },
    );
    assert_eq!(kept.version(), 7);
    assert_eq!(kept.intended_listing(), Some(listed));
    let mut expected: Vec<DeviceAuthPublicKey> = vec![first, second];
    expected.sort_by_key(DeviceAuthPublicKey::serialize);
    assert_eq!(kept.intended_revocations(), expected);
    let published = kept.without_exemption();
    let verified = VerifiedDeviceList::verify(published.bytes(), &owner.account.keys(), None)
        .expect("the carrier holds a list the account signed");
    assert_eq!(verified.version(), 7);
    assert_eq!(verified.devices(), &set_of(&places));
    assert_eq!(published.version(), 7);
    let bytes = published.bytes().to_vec();
    assert_eq!(published.into_bytes(), bytes);
}

#[test]
fn a_received_list_with_the_key_a_keep_intended_still_raises_its_notice() {
    let owner = Owner::new();
    let observed = owner.baseline(&[(1, owner.own, false)]);
    let offered = device_auth_public_key();
    let places = [(1, owner.own, false), (2, offered, false)];
    // A gated operation signed a list that lists `offered` with its intent,
    // but the profile never kept it. The same list, received on any path,
    // is observed with no intended change: the exemption stays with the
    // carrier it was minted in.
    let _kept = owner.kept(
        2,
        &places,
        &ListIntent {
            listed: Some(&offered),
            revoked: &[],
        },
    );
    let received = owner.observe(&owner.list(2, &places), &observed);
    assert_eq!(raised(&received), vec![about(DeviceAdded, 2, offered)]);
}

#[test]
fn a_verified_list_is_observed_with_no_intended_change() {
    let owner = Owner::new();
    let observed = owner.baseline(&[(1, owner.own, false)]);
    let added = device_auth_public_key();
    let transition = ObservedTransition::observe_verified(
        &owner.verified(2, &[(1, owner.own, false), (2, added, false)]),
        &observed,
        &owner.anchor(),
    )
    .expect("observed");
    assert_eq!(raised(&transition), vec![about(DeviceAdded, 2, added)]);
}

#[test]
fn a_kept_list_signed_with_no_intent_exempts_nothing() {
    let owner = Owner::new();
    let observed = owner.baseline(&[(1, owner.own, false)]);
    let added = device_auth_public_key();
    let kept = owner.kept(
        2,
        &[(1, owner.own, false), (2, added, false)],
        &ListIntent::default(),
    );
    assert_eq!(kept.intended_listing(), None);
    assert_eq!(kept.intended_revocations(), []);
    let (transition, published) =
        ObservedTransition::observe_kept(kept, &observed, &owner.anchor()).expect("kept");
    assert_eq!(raised(&transition), vec![about(DeviceAdded, 2, added)]);
    assert_eq!(published.version(), 2);
    let verified = VerifiedDeviceList::verify(published.bytes(), &owner.account.keys(), None)
        .expect("the kept list is the list the account signed");
    assert_eq!(verified.version(), 2);
}

#[test]
fn a_kept_list_of_another_account_is_refused() {
    let owner = Owner::new();
    let observed = owner.baseline(&[(1, owner.own, false)]);
    let stranger = TestAccount::of(SEED_V2);
    let foreign = stranger
        .signer()
        .device_list_with_intent(
            2,
            &set_of(&[(1, device_auth_public_key(), false)]),
            &ListIntent::default(),
            &[],
        )
        .expect("signed");
    assert_eq!(
        ObservedTransition::observe_kept(foreign, &observed, &owner.anchor()).err(),
        Some(ObservationError::WrongAccount)
    );
}
