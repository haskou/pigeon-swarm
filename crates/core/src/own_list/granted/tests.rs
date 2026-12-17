// SPDX-License-Identifier: AGPL-3.0-only
//! The two `TryFrom`s that turn the planned change into the change of one act:
//! each change of the act passes unchanged, each change of the other act is
//! refused with the change it was given.

use pigeon_crypto::{device::DeviceId, device_auth::DeviceAuthKey};

use super::*;

fn key() -> DeviceAuthPublicKey {
    DeviceAuthKey::generate_for_tests()
        .unwrap()
        .public_key()
        .unwrap()
}

/// One change of every variant, each with its own key.
fn every_change() -> [OwnListChange; 7] {
    let device_id = DeviceId::new(2).unwrap();
    [
        OwnListChange::Rejoin,
        OwnListChange::ListLinked(key()),
        OwnListChange::ListRecovering(key()),
        OwnListChange::ListedAgain {
            key: key(),
            device_id,
        },
        OwnListChange::RevokeChosen(key()),
        OwnListChange::RemoveThisDevice(key()),
        OwnListChange::RevokeOwn(key()),
    ]
}

#[test]
fn a_password_change_refuses_the_listing_of_a_recovery() {
    let change = OwnListChange::ListRecovering(key());
    assert_eq!(
        PasswordListChange::try_from(change),
        Err(ChangeOfAnotherAct(change))
    );
}

#[test]
fn a_password_change_refuses_the_revocation_of_a_recovery() {
    let change = OwnListChange::RevokeOwn(key());
    assert_eq!(
        PasswordListChange::try_from(change),
        Err(ChangeOfAnotherAct(change))
    );
}

#[test]
fn a_typed_seed_change_refuses_the_listing_of_a_linking() {
    let change = OwnListChange::ListLinked(key());
    assert_eq!(
        TypedSeedListChange::try_from(change),
        Err(ChangeOfAnotherAct(change))
    );
}

#[test]
fn a_typed_seed_change_refuses_a_revocation_the_user_chose() {
    let change = OwnListChange::RevokeChosen(key());
    assert_eq!(
        TypedSeedListChange::try_from(change),
        Err(ChangeOfAnotherAct(change))
    );
}

#[test]
fn a_typed_seed_change_refuses_the_removal_of_this_device() {
    let change = OwnListChange::RemoveThisDevice(key());
    assert_eq!(
        TypedSeedListChange::try_from(change),
        Err(ChangeOfAnotherAct(change))
    );
}

#[test]
fn every_change_of_an_act_passes_unchanged_and_no_other_does() {
    let mut password = Vec::new();
    let mut typed_seed = Vec::new();
    for change in every_change() {
        if let Ok(accepted) = PasswordListChange::try_from(change) {
            assert_eq!(accepted.as_change(), change);
            password.push(change);
        }
        if let Ok(accepted) = TypedSeedListChange::try_from(change) {
            assert_eq!(accepted.as_change(), change);
            typed_seed.push(change);
        }
    }
    let [rejoin, linked, recovering, again, chosen, this_device, own] = every_change();
    let names = |changes: &[OwnListChange]| -> Vec<&'static str> {
        changes.iter().map(|change| name(*change)).collect()
    };
    assert_eq!(
        names(&password),
        names(&[rejoin, linked, again, chosen, this_device])
    );
    assert_eq!(names(&typed_seed), names(&[rejoin, recovering, again, own]));
}

/// The variant of `change`, without its key.
const fn name(change: OwnListChange) -> &'static str {
    match change {
        OwnListChange::Rejoin => "Rejoin",
        OwnListChange::ListLinked(_) => "ListLinked",
        OwnListChange::ListRecovering(_) => "ListRecovering",
        OwnListChange::ListedAgain { .. } => "ListedAgain",
        OwnListChange::RevokeChosen(_) => "RevokeChosen",
        OwnListChange::RemoveThisDevice(_) => "RemoveThisDevice",
        OwnListChange::RevokeOwn(_) => "RevokeOwn",
    }
}
