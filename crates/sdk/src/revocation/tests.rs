// SPDX-License-Identifier: AGPL-3.0-only
//! The gate of the revocation (spec section 3.2, card PS-401): the list is
//! signed only for the account and the device the confirmation was made for.
//! The authorization is made by hand (`UserAuthorization::for_test`); the
//! password check behind the real one is tested in `profile::tests::authorization`.

use pigeon_core::registration::{FIRST_VERSION, network_ids};
use pigeon_crypto::identity_records::RecordSigner;
use pigeon_crypto::{
    device::DeviceId,
    device_auth::DeviceAuthKey,
    identity_records::{
        AccountKeys,
        device_list::{DeviceStatus, VerifiedDeviceList},
        identity_doc::VerifiedIdentityDoc,
    },
    registration_id::RegistrationId,
    seed::Seed,
};

use super::*;

const SEED: &[u8; 64] = b"abcdefghijklmnopqrstuvwxyz0123456789abcdefghijklmnopqrstuvwxyz01";
const OTHER_SEED: &[u8; 64] = b"0bcdefghijklmnopqrstuvwxyz0123456789abcdefghijklmnopqrstuvwxyz01";

fn id(value: u8) -> DeviceId {
    DeviceId::new(value).unwrap()
}

fn account(seed: &[u8; 64], device_id: u8) -> Account {
    let seed = Seed::from_provisioning(seed).unwrap();
    Account::for_device(seed, id(device_id), RegistrationId::generate())
}

fn account_keys(account: &Account) -> AccountKeys {
    let identity = account.identity().unwrap();
    let identity_pq = account.identity_pq().unwrap();
    let signer = RecordSigner::new(&identity, &identity_pq).unwrap();
    let bytes = signer
        .identity_doc(FIRST_VERSION, network_ids(&[b"public".to_vec()]).unwrap())
        .unwrap();
    VerifiedIdentityDoc::verify(&bytes, &account.account_id().unwrap(), None, None)
        .unwrap()
        .keys()
        .clone()
}

fn key() -> DeviceAuthPublicKey {
    DeviceAuthKey::generate_for_tests()
        .unwrap()
        .public_key()
        .unwrap()
}

fn two_devices() -> (DeviceAuthPublicKey, DeviceAuthPublicKey, DeviceSet) {
    let (own, other) = (key(), key());
    let mut listed = DeviceSet::new();
    listed.add(id(1), own).unwrap();
    listed.add(id(2), other).unwrap();
    (own, other, listed)
}

#[test]
fn a_confirmed_revocation_signs_the_list_with_the_key_revoked_and_no_other_change() {
    let account = account(SEED, 1);
    let (own, other, listed) = two_devices();

    let signed = sign_revocation(
        UserAuthorization::for_test(&account),
        &account,
        &other,
        &listed,
        3,
    )
    .unwrap();

    assert_eq!(signed.version, 4);
    let verified =
        VerifiedDeviceList::verify(&signed.bytes, &account_keys(&account), None).unwrap();
    assert_eq!(
        verified.devices().status(&other),
        Some(DeviceStatus::Revoked(id(2)))
    );
    assert_eq!(
        verified.devices().status(&own),
        Some(DeviceStatus::Active(id(1)))
    );
}

#[test]
fn a_confirmation_of_another_account_signs_nothing() {
    let account = account(SEED, 1);
    let stranger = account_of_another_seed();
    let (_own, other, listed) = two_devices();

    let refused = sign_revocation(
        UserAuthorization::for_test(&stranger),
        &account,
        &other,
        &listed,
        3,
    )
    .err();

    assert_eq!(
        refused,
        Some(RevocationError::Authorization(
            AuthorizationError::ForAnotherDevice
        ))
    );
}

#[test]
fn a_confirmation_of_another_device_of_the_account_signs_nothing() {
    let account = account(SEED, 1);
    let second_device = self::account(SEED, 2);
    let (_own, other, listed) = two_devices();

    let refused = sign_revocation(
        UserAuthorization::for_test(&second_device),
        &account,
        &other,
        &listed,
        3,
    )
    .err();

    assert_eq!(
        refused,
        Some(RevocationError::Authorization(
            AuthorizationError::ForAnotherDevice
        ))
    );
}

#[test]
fn a_confirmed_revocation_of_an_unlisted_key_is_refused_by_the_list() {
    let account = account(SEED, 1);
    let (_own, _other, listed) = two_devices();

    let refused = sign_revocation(
        UserAuthorization::for_test(&account),
        &account,
        &key(),
        &listed,
        3,
    )
    .err();

    assert!(matches!(refused, Some(RevocationError::Core(_))));
}

fn account_of_another_seed() -> Account {
    account(OTHER_SEED, 1)
}
