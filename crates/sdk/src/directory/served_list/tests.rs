// SPDX-License-Identifier: AGPL-3.0-only
//! The exits of a served `DeviceList` that need no profile (holder
//! SL-HOLD-PS1114, D2 and E): X2 refuses the own account, X4 refuses a list of
//! another account than the seed's, X5 lets no bytes out. The accounts are
//! derived from real seeds; the exits read no signature, so the served bytes
//! are any bytes.

use pigeon_core::account::Account;
use pigeon_crypto::{account::AccountId, registration_id::RegistrationId, seed::Seed};

use super::ServedDeviceList;
use crate::error::SdkError;

const OWN_SEED: &[u8; 64] = b"abcdefghijklmnopqrstuvwxyz0123456789abcdefghijklmnopqrstuvwxyz01";
const CONTACT_SEED: &[u8; 64] = b"zyxwvutsrqponmlkjihgfedcba9876543210zyxwvutsrqponmlkjihgfedcba98";

fn account_of(seed: &[u8; 64]) -> AccountId {
    Account::from_seed_bytes(seed, RegistrationId::generate())
        .unwrap()
        .account_id()
        .unwrap()
}

fn served_for(account_id: &AccountId) -> ServedDeviceList {
    ServedDeviceList::served(*account_id.as_bytes(), vec![1, 2, 3])
}

#[test]
fn a_served_own_list_is_refused_as_a_contact_list() {
    let own = account_of(OWN_SEED);

    assert_eq!(
        served_for(&own).of_contact(&own),
        Err(SdkError::OwnListAsContactList)
    );
}

#[test]
fn a_served_contact_list_leaves_as_the_contact_list() {
    let own = account_of(OWN_SEED);
    let contact = account_of(CONTACT_SEED);

    assert_eq!(served_for(&contact).of_contact(&own), Ok(vec![1, 2, 3]));
}

#[test]
fn the_recovery_exit_refuses_a_list_of_another_account() {
    let seed = Seed::from_provisioning(OWN_SEED).unwrap();
    let other = account_of(CONTACT_SEED);

    assert_eq!(
        served_for(&other).for_recovery(&seed),
        Err(SdkError::ServedListOfAnotherAccount)
    );
}

#[test]
fn the_recovery_exit_gives_the_list_of_the_account_of_the_seed() {
    let seed = Seed::from_provisioning(OWN_SEED).unwrap();
    let own = account_of(OWN_SEED);

    assert_eq!(served_for(&own).for_recovery(&seed), Ok(vec![1, 2, 3]));
}

#[test]
fn the_comparison_exit_tells_the_served_bytes_from_others() {
    let served = served_for(&account_of(OWN_SEED));

    assert!(served.is(&[1, 2, 3]));
    assert!(!served.is(&[1, 2]));
}
