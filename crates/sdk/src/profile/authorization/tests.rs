// SPDX-License-Identifier: AGPL-3.0-only
//! A spent authorization gives its grant for the account and the device it was
//! made for, and for no other: each half of the check has a case of its own.

use pigeon_core::account::Account;
use pigeon_crypto::{
    device::DeviceId,
    mothers::{provisioning_a, provisioning_b},
    registration_id::RegistrationId,
};

use super::UserAuthorization;

#[test]
fn the_grant_goes_to_the_account_and_the_device_it_was_spent_for_only() {
    let account = Account::from_seed_bytes(provisioning_a(), RegistrationId::generate()).unwrap();
    let account_id = account.account_id().unwrap();
    let spend = || {
        UserAuthorization::for_test(&account)
            .spend_for(&account)
            .unwrap()
    };

    assert!(
        spend()
            .consume_for(&account_id, account.device_id())
            .is_some()
    );

    let other_device = DeviceId::new(2).unwrap();
    assert_ne!(other_device, account.device_id());
    assert!(
        spend().consume_for(&account_id, other_device).is_none(),
        "the same account, another device id"
    );

    let stranger = Account::from_seed_bytes(provisioning_b(), RegistrationId::generate()).unwrap();
    assert!(
        spend()
            .consume_for(&stranger.account_id().unwrap(), account.device_id())
            .is_none(),
        "another account, the same device id"
    );
}
