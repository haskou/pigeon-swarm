// SPDX-License-Identifier: AGPL-3.0-only
//! HS4 of the holder of the revoke rotation: the one
//! enumeration of the accounts a write grant may go to (ADR 0021 section 2.5;
//! spec section 4.5.7; row W8 of section 3.2.1). Every accepted correspondent
//! with a contact is in, a trust record of any kind included (the carrier's
//! filter of the linking provisioning is not this rule); the own account and a
//! contact that is no correspondent are out; a damaged contact or
//! correspondent record is out and counted. A real profile on a `SQLCipher`
//! file and contacts accepted from really signed records.

use pigeon_core::{account::Account, registration::network_ids};
use pigeon_crypto::{
    account::AccountId, device_auth::DeviceAuthKey, mothers, registration_id::RegistrationId,
};
use pigeon_platform::clock::ManualClock;

use crate::profile::Profile;
use crate::test_support::seed::pq_key_of;

const PASSWORD: &str = "grantees test password";

/// A day in 2027, in Unix seconds.
const NOW_SECONDS: u64 = 1_800_000_000;

/// A profile of the account of test mother A on a file that lives as long as
/// the value.
struct Owner {
    _directory: tempfile::TempDir,
    profile: Profile,
}

impl Owner {
    fn new() -> Self {
        let directory = tempfile::tempdir().unwrap();
        let profile = Profile::open_or_create(
            &directory.path().join("profile.db"),
            PASSWORD.as_bytes(),
            mothers::provisioning_a(),
        )
        .unwrap();
        Self {
            _directory: directory,
            profile,
        }
    }

    /// The account of `seed` becomes a contact, from records it really signed.
    fn contact(&self, seed: &[u8; 64]) -> AccountId {
        let account = Account::from_seed_bytes(seed, RegistrationId::generate()).unwrap();
        let records = crate::test_support::signing::first_records(
            &account,
            &DeviceAuthKey::generate_for_tests().unwrap(),
            network_ids(&[b"public".to_vec()]).unwrap(),
            &ManualClock::at_unix_secs(NOW_SECONDS),
        )
        .unwrap();
        let account_id = account.account_id().unwrap();
        self.profile
            .accept_contact_crypto(&account_id, &records.identity_doc, &records.device_list)
            .unwrap();
        account_id
    }

    /// The account of `seed` becomes a contact and an accepted correspondent.
    fn correspondent(&self, seed: &[u8; 64]) -> AccountId {
        let account = self.contact(seed);
        self.profile.add_correspondent_crypto(&account).unwrap();
        account
    }

    fn grantees(&self) -> (Vec<AccountId>, usize) {
        let grantees = self.profile.grantees().unwrap();
        (grantees.accounts, grantees.skipped)
    }
}

fn ascending(mut accounts: Vec<AccountId>) -> Vec<AccountId> {
    accounts.sort_by_key(|account| *account.as_bytes());
    accounts
}

#[test]
fn every_accepted_correspondent_is_a_grantee_whatever_its_trust_record_and_no_other_account_is() {
    let owner = Owner::new();
    let plain = owner.correspondent(mothers::provisioning_b());
    let verified = owner.correspondent(mothers::provisioning_c());
    let changed = owner.correspondent(mothers::provisioning_d());
    let stranger = owner.contact(mothers::provisioning_e());
    let own = owner.correspondent(mothers::provisioning_a());
    assert_eq!(&own, owner.profile.account_id());
    owner
        .profile
        .set_trust_state_for_tests(&verified, true, None, None);
    let other_identity = pq_key_of(mothers::provisioning_e());
    owner
        .profile
        .set_trust_state_for_tests(&changed, false, Some(&other_identity), None);

    let (accounts, skipped) = owner.grantees();

    assert_eq!(accounts, ascending(vec![plain, verified, changed]));
    assert!(
        !accounts.contains(&stranger),
        "a contact only is no grantee"
    );
    assert!(!accounts.contains(&own), "never the own account");
    assert_eq!(skipped, 0, "nothing was damaged");
}

#[test]
fn a_damaged_contact_or_correspondent_record_is_no_grantee_and_is_counted() {
    let owner = Owner::new();
    let damaged_contact = owner.correspondent(mothers::provisioning_b());
    let damaged_correspondent = owner.correspondent(mothers::provisioning_c());
    let sound = owner.correspondent(mothers::provisioning_d());
    owner
        .profile
        .damage_contact_record_for_tests(&damaged_contact);
    owner
        .profile
        .damage_correspondent_record_for_tests(&damaged_correspondent);

    let (accounts, skipped) = owner.grantees();

    assert_eq!(accounts, vec![sound]);
    assert_eq!(skipped, 2, "each damaged record is counted, never silent");
}

#[test]
fn the_contact_of_a_stranger_is_never_read_so_a_damaged_one_is_not_counted() {
    let owner = Owner::new();
    let sound = owner.correspondent(mothers::provisioning_b());
    let stranger = owner.contact(mothers::provisioning_c());
    owner.profile.damage_contact_record_for_tests(&stranger);

    let (accounts, skipped) = owner.grantees();

    assert_eq!(accounts, vec![sound]);
    assert_eq!(
        skipped, 0,
        "a contact no correspondent record names is not read"
    );
}
