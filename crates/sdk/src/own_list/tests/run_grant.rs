// SPDX-License-Identifier: AGPL-3.0-only
//! The grant of a publication pairs each planned change with a unit of its own
//! act only (ADR 0028 section 2.2 rule 2): a change of the other act is refused
//! before any unit is taken, so nothing is signed, and the units of the act
//! run out after `MAX_LISTING_ATTEMPTS` lists.

use pigeon_core::own_list::{GrantedChange, OwnListChange};
use pigeon_crypto::registration_id::RegistrationId;

use super::{Account, OwnListError, new_key};
use crate::{
    own_list::operation::RunGrant, profile::own_records::MAX_LISTING_ATTEMPTS,
    test_support::signing::listing_grant,
};

fn account() -> Account {
    Account::from_seed_bytes(
        pigeon_crypto::mothers::provisioning_a(),
        RegistrationId::new(7).unwrap(),
    )
    .unwrap()
}

/// Takes every unit `grant` has left for `change`; the count taken.
fn drain(grant: &mut RunGrant, change: OwnListChange) -> usize {
    let mut taken = 0;
    while grant.granted(change).is_ok() {
        taken += 1;
    }
    taken
}

#[test]
fn a_password_grant_signs_nothing_for_a_recovery_change_and_keeps_its_units() {
    let mut grant = RunGrant::Password(listing_grant(&account()));
    for change in [
        OwnListChange::ListRecovering(new_key()),
        OwnListChange::RevokeOwn(new_key()),
    ] {
        assert!(matches!(
            grant.granted(change),
            Err(OwnListError::WrongWitness)
        ));
    }
    assert_eq!(
        drain(&mut grant, OwnListChange::Rejoin),
        MAX_LISTING_ATTEMPTS
    );
}

#[test]
fn a_typed_seed_grant_signs_nothing_for_a_linking_or_a_confirmed_revocation_and_keeps_its_units() {
    let mut grant = RunGrant::TypedSeed(listing_grant(&account()));
    for change in [
        OwnListChange::ListLinked(new_key()),
        OwnListChange::RevokeChosen(new_key()),
        OwnListChange::RemoveThisDevice(new_key()),
    ] {
        assert!(matches!(
            grant.granted(change),
            Err(OwnListError::WrongWitness)
        ));
    }
    assert_eq!(
        drain(&mut grant, OwnListChange::Rejoin),
        MAX_LISTING_ATTEMPTS
    );
}

#[test]
fn each_grant_pairs_its_own_change_with_a_unit_of_its_act_until_it_is_used_up() {
    let listed = new_key();
    let mut password = RunGrant::Password(listing_grant(&account()));
    assert!(matches!(
        password.granted(OwnListChange::ListLinked(listed)),
        Ok(GrantedChange::Password(change, _)) if change.as_change() == OwnListChange::ListLinked(listed)
    ));
    let mut typed_seed = RunGrant::TypedSeed(listing_grant(&account()));
    assert!(matches!(
        typed_seed.granted(OwnListChange::ListRecovering(listed)),
        Ok(GrantedChange::TypedSeed(change, _)) if change.as_change() == OwnListChange::ListRecovering(listed)
    ));
    assert_eq!(
        drain(&mut password, OwnListChange::Rejoin),
        MAX_LISTING_ATTEMPTS - 1
    );
    assert!(matches!(
        password.granted(OwnListChange::Rejoin),
        Err(OwnListError::VersionFloorNotReached)
    ));
}
