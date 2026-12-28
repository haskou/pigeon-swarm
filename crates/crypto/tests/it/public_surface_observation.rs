// SPDX-License-Identifier: AGPL-3.0-only
//! ADR 0027 section 2.5: the signature of every public function
//! of the own-device observation domain is pinned here, next to the list
//! `public_items.txt` that `public_inventory.rs` compares with the source
//! (ADR 0001 section 2.7 rule 1). A change of a parameter or a return type
//! fails the coercion, not only the list. In particular no function builds an
//! `ObservedTransition` from a bare set or from notices: the only makers take
//! a list (received bytes, or a verified list) and the observed set with its
//! anchor, or a list this device signed with its intended change, or, for a
//! baseline, the verified lists and the own key. No
//! function builds an `OwnDeviceAnchor` but the baseline constructors and the
//! strict decode that takes the observed set it must match.
#![allow(
    clippy::type_complexity,
    reason = "each binding spells a full signature on purpose; aliases would hide it"
)]

use std::collections::BTreeSet;
use std::marker::PhantomData;

use pigeon_crypto::account::AccountId;
use pigeon_crypto::device::DeviceId;
use pigeon_crypto::device_auth::DeviceAuthPublicKey;
use pigeon_crypto::error::RecordError;
use pigeon_crypto::identity_records::device_list::observation::anchor::OwnDeviceAnchor;
use pigeon_crypto::identity_records::device_list::observation::error::ObservationError;
use pigeon_crypto::identity_records::device_list::observation::intended::{
    IntendedDeviceList, KeptDeviceList, ListIntent,
};
use pigeon_crypto::identity_records::device_list::observation::notice::{
    NoticeAnswer, NoticeAnswerState, OwnDeviceNotice, OwnDeviceNoticeKind,
};
use pigeon_crypto::identity_records::device_list::observation::observed_set::{
    ObservedKeyState, ObservedSet,
};
use pigeon_crypto::identity_records::device_list::observation::raw::RawObservation;
use pigeon_crypto::identity_records::device_list::observation::transition::ObservedTransition;
use pigeon_crypto::identity_records::device_list::{DeviceSet, VerifiedDeviceList};
use pigeon_crypto::identity_records::listing_grant::{ListingUnit, PasswordAct, TypedSeedAct};
use pigeon_crypto::identity_records::{AccountKeys, RecordSigner};

#[test]
fn the_observation_step_functions_have_the_documented_signatures() {
    let _: fn(
        &[u8],
        &AccountKeys,
        &ObservedSet,
        &OwnDeviceAnchor,
    ) -> Result<ObservedTransition, ObservationError> = ObservedTransition::observe_received;
    let _: fn(
        &VerifiedDeviceList,
        &ObservedSet,
        &OwnDeviceAnchor,
    ) -> Result<ObservedTransition, ObservationError> = ObservedTransition::observe_verified;
    let _: fn(
        IntendedDeviceList,
        &ObservedSet,
        &OwnDeviceAnchor,
    ) -> Result<(ObservedTransition, KeptDeviceList), ObservationError> =
        ObservedTransition::observe_kept;
    let _: fn(
        &VerifiedDeviceList,
        &DeviceAuthPublicKey,
    ) -> Result<ObservedTransition, ObservationError> = ObservedTransition::account_creation;
    let _: fn(
        &VerifiedDeviceList,
        &DeviceAuthPublicKey,
    ) -> Result<ObservedTransition, ObservationError> = ObservedTransition::recovery;
    let _: fn(
        &VerifiedDeviceList,
        &VerifiedDeviceList,
        &DeviceAuthPublicKey,
    ) -> Result<ObservedTransition, ObservationError> = ObservedTransition::activation;
    let _: for<'a> fn(&'a ObservedTransition) -> &'a ObservedSet = ObservedTransition::previous;
    let _: for<'a> fn(&'a ObservedTransition) -> &'a ObservedSet = ObservedTransition::observed;
    let _: for<'a> fn(&'a ObservedTransition) -> &'a OwnDeviceAnchor = ObservedTransition::anchor;
    let _: for<'a> fn(&'a ObservedTransition) -> &'a [OwnDeviceNotice] =
        ObservedTransition::notices;
    let _: for<'a> fn(&'a ObservedTransition) -> &'a [(DeviceId, DeviceAuthPublicKey)] =
        ObservedTransition::newly_revoked;
    let _: fn(&ObservedTransition) -> u64 = ObservedTransition::list_version;
    let _: fn(&ObservedTransition) -> bool = ObservedTransition::changes_nothing;
}

#[test]
fn the_observed_set_functions_have_the_documented_signatures() {
    let _: fn(AccountId) -> ObservedSet = ObservedSet::empty;
    let _: for<'a> fn(&'a ObservedSet) -> &'a AccountId = ObservedSet::account_id;
    let _: fn(&ObservedSet) -> usize = ObservedSet::len;
    let _: fn(&ObservedSet) -> bool = ObservedSet::is_empty;
    let _: fn(&ObservedSet) -> Option<u64> = ObservedSet::observation_full_version;
    let _: fn(&ObservedSet, &DeviceAuthPublicKey) -> Option<(DeviceId, ObservedKeyState)> =
        ObservedSet::status;
    let _: fn(&ObservedSet, &DeviceAuthPublicKey) -> bool = ObservedSet::is_revoked;
    let _: fn(&ObservedSet) -> Vec<DeviceAuthPublicKey> = ObservedSet::revoked_keys;
    let _: fn(&ObservedSet) -> Vec<(DeviceId, DeviceAuthPublicKey, ObservedKeyState)> =
        ObservedSet::keys;
    let _: fn(&ObservedSet) -> Vec<u8> = ObservedSet::to_bytes;
    let _: fn(&[u8], &AccountId, Option<u64>) -> Result<ObservedSet, ObservationError> =
        ObservedSet::from_bytes;
}

#[test]
fn the_anchor_functions_have_the_documented_signatures() {
    let _: for<'a> fn(&'a OwnDeviceAnchor) -> &'a DeviceAuthPublicKey = OwnDeviceAnchor::own_key;
    let _: fn(&OwnDeviceAnchor) -> DeviceId = OwnDeviceAnchor::listing_id;
    let _: fn(&OwnDeviceAnchor) -> Vec<DeviceAuthPublicKey> = OwnDeviceAnchor::baseline_tombstones;
    let _: fn(&OwnDeviceAnchor) -> Vec<u8> = OwnDeviceAnchor::to_bytes;
    let _: fn(&[u8], &ObservedSet) -> Result<OwnDeviceAnchor, ObservationError> =
        OwnDeviceAnchor::from_bytes;
}

/// The raw observation answers for a key the caller holds and gives the checked hits: no function
/// gives a key of it that was not checked.
#[test]
fn the_raw_observation_functions_have_the_documented_signatures() {
    let _: fn(&[u8], &[u8], &AccountId, Option<u64>) -> Result<RawObservation, ObservationError> =
        RawObservation::from_rows;
    let _: fn(&RawObservation, &DeviceAuthPublicKey) -> bool = RawObservation::is_revoked;
    let _: fn(&RawObservation, &DeviceAuthPublicKey, u64) -> bool = RawObservation::revokes;
    let _: fn(&RawObservation, &BTreeSet<[u8; 32]>) -> Vec<DeviceAuthPublicKey> =
        RawObservation::revoked_in;
}

#[test]
fn the_notice_functions_have_the_documented_signatures() {
    let _: fn(OwnDeviceNoticeKind) -> u8 = OwnDeviceNoticeKind::to_byte;
    let _: fn(u8) -> Result<OwnDeviceNoticeKind, ObservationError> = OwnDeviceNoticeKind::from_byte;
    let _: fn(OwnDeviceNoticeKind) -> bool = OwnDeviceNoticeKind::names_a_key;
    let _: fn(NoticeAnswerState) -> u8 = NoticeAnswerState::to_byte;
    let _: fn(u8) -> Result<NoticeAnswerState, ObservationError> = NoticeAnswerState::from_byte;
    let _: fn(NoticeAnswer) -> NoticeAnswerState = NoticeAnswer::state;
    let _: fn(
        OwnDeviceNoticeKind,
        Option<(DeviceId, DeviceAuthPublicKey)>,
    ) -> Result<OwnDeviceNotice, ObservationError> = OwnDeviceNotice::new;
    let _: fn(&OwnDeviceNotice) -> OwnDeviceNoticeKind = OwnDeviceNotice::kind;
    let _: fn(&OwnDeviceNotice) -> Option<(DeviceId, DeviceAuthPublicKey)> = OwnDeviceNotice::key;
}

/// The intended change of a gated operation is
/// minted only by the signature of its list. The one maker of the carrier is
/// the signer, which takes a unit of a listing grant of either act, the request and the list it
/// signs; the carrier gives the bytes and reads of the change, never the change itself, and its
/// bytes leave by value only as a kept list.
#[test]
fn the_intended_change_is_minted_only_by_the_signer() {
    // The signer's lifetime belongs to its `impl`, so it is bound once per
    // instantiation rather than for every lifetime.
    fn signer_method<'keys>(_: PhantomData<&'keys ()>) {
        let _: fn(
            &RecordSigner<'keys>,
            ListingUnit<PasswordAct>,
            u64,
            &DeviceSet,
            &ListIntent<'_>,
            &[&VerifiedDeviceList],
        ) -> Result<IntendedDeviceList, RecordError> = RecordSigner::<'keys>::own_device_list;
        let _: fn(
            &RecordSigner<'keys>,
            ListingUnit<TypedSeedAct>,
            u64,
            &DeviceSet,
            &ListIntent<'_>,
            &[&VerifiedDeviceList],
        ) -> Result<IntendedDeviceList, RecordError> = RecordSigner::<'keys>::own_device_list;
    }
    signer_method(PhantomData);
    let _: fn(IntendedDeviceList) -> KeptDeviceList = IntendedDeviceList::without_exemption;
    let _: for<'a> fn(&'a KeptDeviceList) -> &'a [u8] = KeptDeviceList::bytes;
    let _: fn(KeptDeviceList) -> Vec<u8> = KeptDeviceList::into_bytes;
    let _: fn(&KeptDeviceList) -> u64 = KeptDeviceList::version;
    let _: fn(&IntendedDeviceList) -> u64 = IntendedDeviceList::version;
    let _: fn(&IntendedDeviceList) -> Option<DeviceAuthPublicKey> =
        IntendedDeviceList::intended_listing;
    let _: fn(&IntendedDeviceList) -> Vec<DeviceAuthPublicKey> =
        IntendedDeviceList::intended_revocations;
    let request = ListIntent::default();
    let ListIntent { listed, revoked } = request;
    let _: (Option<&DeviceAuthPublicKey>, &[DeviceAuthPublicKey]) = (listed, revoked);
}
