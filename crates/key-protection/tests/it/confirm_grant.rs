// SPDX-License-Identifier: AGPL-3.0-only
//! The grant that a confirmed password gives (ADR 0028 section 2.2 rule 2): the
//! password unlocks the key file again, its root key opens the seed sealed in
//! this profile, and the grant is bound to that seed. A wrong password and a key
//! file of another profile give no grant (an `Err` holds none): the cases of
//! `errors.rs`.

use pigeon_crypto::{
    device::DeviceId,
    device_auth::DeviceAuthKey,
    error::RecordError,
    identity_records::{
        RecordSigner,
        device_list::{DeviceSet, VerifiedDeviceList, observation::intended::ListIntent},
        listing_grant::{ListingGrant, PasswordAct},
    },
    seed::Seed,
};
use pigeon_key_protection::confirm::confirm_password;

use crate::support::{self, PASSWORD, Tier, another_seed, seed};

/// Signs version 2 of a list that lists a fresh key, with the signer of `seed`
/// and one unit of `grant`.
fn sign_with(seed: &Seed, grant: &mut ListingGrant<PasswordAct>) -> Result<Vec<u8>, RecordError> {
    let identity = seed.identity().unwrap();
    let identity_pq = seed.identity_pq().unwrap();
    let signer = RecordSigner::new(&identity, &identity_pq).unwrap();
    let key = DeviceAuthKey::generate_for_tests()
        .unwrap()
        .public_key()
        .unwrap();
    let mut devices = DeviceSet::new();
    devices.add(DeviceId::new(1).unwrap(), key).unwrap();
    let unit = grant.take().expect("a unit is left");
    let own_list = signer.own_device_list(
        unit,
        2,
        &devices,
        &ListIntent {
            listed: Some(&key),
            revoked: &[],
        },
        &[],
    )?;
    let kept = own_list.without_exemption();
    let verified = VerifiedDeviceList::verify(kept.bytes(), signer.keys(), None).unwrap();
    assert_eq!(verified.version(), 2);
    Ok(kept.into_bytes())
}

#[test]
fn confirm_password_gives_a_grant_of_this_profile() {
    let mut profile = support::create(Tier::PasswordOnly);

    let (_account, mut grant) = confirm_password(
        &profile.path,
        &profile.opened.database,
        PASSWORD.as_bytes(),
        &mut profile.lock,
        &profile.ports.ports(),
    )
    .unwrap();

    assert!(sign_with(&seed(), &mut grant).is_ok());
    assert_eq!(
        sign_with(&another_seed(), &mut grant),
        Err(RecordError::WrongAccount),
        "the grant of this profile signs for no other account"
    );
    assert!(sign_with(&seed(), &mut grant).is_ok());
}
