// SPDX-License-Identifier: AGPL-3.0-only
//! The anchor of the last baseline is written with the first observed set and judged against every transition.

use super::support::{
    ANCHOR_RECORD, NOTICES_RECORD, OBSERVED_SET_RECORD, Owner, RAISED_AT, commit, id, set_of,
};
use crate::own_records::support::Profile;
use pigeon_crypto::device_auth::DeviceAuthPublicKey;
use pigeon_crypto::mothers::device_auth_public_key;
use pigeon_store::error::{OwnDeviceError, StoreError};
use pigeon_store::own_device_notices::{load_observed_set, load_own_anchor};

/// A larger key than `than` (byte order), or a smaller one.
fn key_ordered(than: &DeviceAuthPublicKey, larger: bool) -> DeviceAuthPublicKey {
    loop {
        let key = device_auth_public_key();
        if (key.serialize() > than.serialize()) == larger {
            return key;
        }
    }
}

#[test]
fn the_anchor_is_written_with_the_first_observed_set_and_loads_back_after_a_restart() {
    let mut profile = Profile::new();
    let owner = Owner::new();
    let tombstone = key_ordered(&owner.own, true);
    let baseline = owner.recovered(&set_of(&[(1, owner.own, false), (2, tombstone, true)]));
    assert_eq!(
        load_own_anchor(&profile.database, owner.keys().account_id()),
        Ok(None)
    );
    commit(&profile.database, &baseline, RAISED_AT).expect("baseline");
    profile.restart();
    let anchor = load_own_anchor(&profile.database, owner.keys().account_id())
        .expect("loads")
        .expect("stored");
    assert_eq!(&anchor, baseline.anchor());
    assert_eq!(anchor.listing_id(), id(1));
    assert_eq!(anchor.baseline_tombstones(), vec![tombstone]);
    // A later commit leaves the anchor as it was.
    let transition = owner.observe(
        2,
        &set_of(&[
            (1, owner.own, false),
            (2, tombstone, true),
            (3, device_auth_public_key(), false),
        ]),
        baseline.observed(),
    );
    commit(&profile.database, &transition, RAISED_AT).expect("committed");
    assert_eq!(
        profile
            .database
            .get(ANCHOR_RECORD)
            .expect("read")
            .as_deref()
            .map(Vec::as_slice),
        Some(anchor.to_bytes().as_slice())
    );
}

#[test]
fn a_transition_judged_against_another_anchor_is_refused_and_writes_nothing() {
    let profile = Profile::new();
    let owner = Owner::new();
    let baseline = owner.baseline(&set_of(&[(1, owner.own, false)]));
    commit(&profile.database, &baseline, RAISED_AT).expect("baseline");
    // Another anchor that matches the stored set: the same own key with the
    // listing id 2, from a recovery baseline that was never stored.
    let other = owner.recovered(&set_of(&[(2, owner.own, false)]));
    assert_ne!(other.anchor(), baseline.anchor());
    let transition = owner.observe(
        2,
        &set_of(&[(1, owner.own, false), (3, device_auth_public_key(), false)]),
        baseline.observed(),
    );
    let before = profile.database.get(OBSERVED_SET_RECORD).expect("read");
    assert_eq!(
        commit(&profile.database, &transition, RAISED_AT),
        Err(StoreError::OwnDevice(OwnDeviceError::ObservedSetChanged))
    );
    assert_eq!(
        profile.database.get(OBSERVED_SET_RECORD).expect("read"),
        before
    );
    assert_eq!(profile.database.get(NOTICES_RECORD).expect("read"), None);
}

#[test]
fn a_stored_anchor_that_is_malformed_or_does_not_match_the_observed_set_is_refused() {
    let profile = Profile::new();
    let owner = Owner::new();
    let (tombstone, listed) = (key_ordered(&owner.own, true), key_ordered(&owner.own, true));
    let baseline = owner.recovered(&set_of(&[
        (1, owner.own, false),
        (2, tombstone, true),
        (3, listed, false),
    ]));
    commit(&profile.database, &baseline, RAISED_AT).expect("baseline");
    let account_id = *owner.keys().account_id();
    let stored = profile
        .database
        .get(ANCHOR_RECORD)
        .expect("read")
        .expect("stored");
    // L outside 1..=127; T naming a key the set holds as listed.
    let mut listing_id_zero = stored.clone();
    listing_id_zero[34] = 0;
    let mut listed_in_t = stored.clone();
    listed_in_t[37..].copy_from_slice(&listed.serialize());
    for planted in [listing_id_zero, listed_in_t] {
        profile
            .database
            .put(ANCHOR_RECORD, &planted)
            .expect("planted");
        assert_eq!(
            load_own_anchor(&profile.database, &account_id),
            Err(StoreError::OwnDevice(OwnDeviceError::ObservedSetMalformed))
        );
        assert_eq!(
            load_observed_set(&profile.database, &account_id),
            Err(StoreError::OwnDevice(OwnDeviceError::ObservedSetMalformed))
        );
    }
    // A set with no anchor.
    profile.database.delete(ANCHOR_RECORD).expect("removed");
    assert_eq!(
        load_own_anchor(&profile.database, &account_id),
        Err(StoreError::OwnDevice(OwnDeviceError::ObservedSetMalformed))
    );
    // An anchor with no set.
    profile
        .database
        .put(ANCHOR_RECORD, &stored)
        .expect("planted");
    profile
        .database
        .delete(OBSERVED_SET_RECORD)
        .expect("removed");
    assert_eq!(
        load_own_anchor(&profile.database, &account_id),
        Err(StoreError::OwnDevice(OwnDeviceError::ObservedSetMalformed))
    );
}
