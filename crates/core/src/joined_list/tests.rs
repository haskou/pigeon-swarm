// SPDX-License-Identifier: AGPL-3.0-only
use pigeon_crypto::{
    account::AccountId,
    device::DeviceId,
    device_auth::{DeviceAuthKey, DeviceAuthPublicKey},
    identity_records::{
        AccountKeys,
        device_list::{DeviceStatus, VerifiedDeviceList},
        identity_doc::VerifiedIdentityDoc,
    },
    registration_id::RegistrationId,
    seed::Seed,
};

use super::*;
use crate::registration::{FIRST_VERSION, network_ids};

const SEED: &[u8; 64] = b"abcdefghijklmnopqrstuvwxyz0123456789abcdefghijklmnopqrstuvwxyz01";

fn id(value: u8) -> DeviceId {
    DeviceId::new(value).unwrap()
}

fn account() -> Account {
    let seed = Seed::from_provisioning(SEED).unwrap();
    Account::for_device(seed, id(1), RegistrationId::generate())
}

fn account_keys(account: &Account) -> AccountKeys {
    let identity = account.identity().unwrap();
    let identity_pq = account.identity_pq().unwrap();
    let signer = RecordSigner::new(&identity, &identity_pq).unwrap();
    let bytes = signer
        .identity_doc(FIRST_VERSION, network_ids(&[b"public".to_vec()]).unwrap())
        .unwrap();
    let account_id: AccountId = account.account_id().unwrap();
    VerifiedIdentityDoc::verify(&bytes, &account_id, None, None)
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

#[test]
fn the_join_is_signed_as_it_is_one_version_above_the_floor() {
    let account = account();
    let (own, revoked) = (key(), key());
    let mut join = DeviceSet::new();
    join.add(id(1), own).unwrap();
    join.add(id(2), revoked).unwrap();
    join.revoke(&revoked).unwrap();
    let signed = sign_join(&account, &join, 6, &[revoked]).unwrap();
    assert_eq!(signed.version(), 7);
    assert_eq!(signed.intended_listing(), None);
    assert_eq!(signed.intended_revocations(), vec![revoked]);
    let verified =
        VerifiedDeviceList::verify(signed.bytes(), &account_keys(&account), None).unwrap();
    assert_eq!(verified.version(), 7);
    assert_eq!(verified.devices(), &join);
    assert_eq!(
        verified.devices().status(&own),
        Some(DeviceStatus::Active(id(1)))
    );
}

#[test]
fn a_floor_at_the_top_of_the_version_range_is_refused() {
    let error = sign_join(&account(), &DeviceSet::new(), u64::MAX, &[]).err();
    assert_eq!(
        error,
        Some(CoreError::Record(RecordError::VersionExhausted))
    );
}

#[test]
fn an_offered_key_the_join_does_not_revoke_is_refused_and_nothing_is_signed() {
    let account = account();
    let (own, offered) = (key(), key());
    let mut join = DeviceSet::new();
    join.add(id(1), own).unwrap();
    join.add(id(2), offered).unwrap();
    assert_eq!(
        sign_join(&account, &join, 6, &[offered]).err(),
        Some(CoreError::Record(RecordError::UnknownDevice))
    );
}
