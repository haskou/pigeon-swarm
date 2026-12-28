// SPDX-License-Identifier: AGPL-3.0-only
//! The accepted correspondents the linking provisioning carries (ADR 0025
//! section 2.8.2): a real profile on a `SQLCipher` file, contacts accepted from
//! really signed records, and the set read through
//! [`Profile::carried_correspondents`]. Only the contacts that are accepted
//! correspondents are carried, and damage is reported, never copied. A contact
//! with a trust record (verified, changed, acknowledged) is not carried either,
//! and is counted (spec section 3.8.7).

use std::{
    fmt::Write as _,
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use pigeon_core::{account::Account, registration::network_ids};
use pigeon_crypto::{
    account::AccountId,
    clock::Clock,
    device::DeviceId,
    device_auth::DeviceAuthKey,
    identity_records::{RecordSigner, device_list::DeviceSet},
    registration_id::RegistrationId,
};
use pigeon_store::{correspondents::plant_row_for_a_test, heard_from};

use crate::profile::Profile;
use crate::test_support::seed::account_id_of;
use crate::test_support::seed::pq_key_of;

const OWNER_SEED: &[u8; 64] = pigeon_crypto::mothers::provisioning_c();
const ALICE_SEED: &[u8; 64] = pigeon_crypto::mothers::provisioning_a();
const BOB_SEED: &[u8; 64] = pigeon_crypto::mothers::provisioning_b();
const CAROL_SEED: &[u8; 64] = pigeon_crypto::mothers::provisioning_d();
const DAVID_SEED: &[u8; 64] = pigeon_crypto::mothers::provisioning_e();
const PASSWORD: &str = "correspondents test password";

mod fanout;

struct TestClock;

impl Clock for TestClock {
    fn now(&self) -> SystemTime {
        UNIX_EPOCH + Duration::from_hours(500_000)
    }
}

/// A profile of the account of [`OWNER_SEED`] on a file that lives as long as
/// the value.
struct Owner {
    _directory: tempfile::TempDir,
    profile: Profile,
}

impl Owner {
    fn new() -> Self {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("profile.db");
        let profile = Profile::open_or_create(&path, PASSWORD.as_bytes(), OWNER_SEED).unwrap();
        Self {
            _directory: directory,
            profile,
        }
    }

    /// Makes the account of `seed` a contact, from records it really signed, and
    /// returns its id.
    fn contact(&self, seed: &[u8; 64]) -> AccountId {
        self.contact_listing(seed, &[b"public".to_vec()])
    }

    /// As [`Owner::contact`], with an `IdentityDoc` that lists `networks`.
    fn contact_listing(&self, seed: &[u8; 64], networks: &[Vec<u8>]) -> AccountId {
        let account = Account::from_seed_bytes(seed, RegistrationId::generate()).unwrap();
        let device_key = DeviceAuthKey::generate_for_tests().unwrap();
        let networks = network_ids(networks).unwrap();
        let records = crate::test_support::signing::first_records(
            &account,
            &device_key,
            networks,
            &TestClock,
        )
        .unwrap();
        let account_id = account.account_id().unwrap();
        self.profile
            .accept_contact_crypto(&account_id, &records.identity_doc, &records.device_list)
            .unwrap();
        account_id
    }

    /// As [`Owner::contact_listing`], for an account of two active devices.
    fn contact_of_two_devices(&self, seed: &[u8; 64], networks: &[Vec<u8>]) -> AccountId {
        let account_id = self.contact_listing(seed, networks);
        let held = self.profile.read_contact(&account_id).unwrap().unwrap();
        let contact = held.contact;
        let mut devices = DeviceSet::new();
        for (device_id, key) in contact.device_list_crypto().devices().active() {
            devices.add(device_id, key).unwrap();
        }
        let second = pigeon_crypto::mothers::device_auth_public_key();
        devices.add(DeviceId::new(2).unwrap(), second).unwrap();
        let account = Account::from_seed_bytes(seed, RegistrationId::generate()).unwrap();
        let (identity, identity_pq) = (account.identity().unwrap(), account.identity_pq().unwrap());
        let signer = RecordSigner::new(&identity, &identity_pq).unwrap();
        let list = crate::test_support::signing::device_list(&signer, 2, &devices).unwrap();
        let document = contact.identity_doc_bytes();
        self.profile
            .accept_contact_crypto(&account_id, document, &list)
            .unwrap();
        account_id
    }

    fn carried(&self) -> (Vec<[u8; 32]>, usize) {
        let carried = self.profile.carried_correspondents().unwrap();
        (carried.accounts, carried.skipped)
    }
}

/// The name a record of `prefix` is stored under for `account`.
fn record_name(prefix: &str, account: &AccountId) -> String {
    let digits = account
        .as_bytes()
        .iter()
        .fold(String::new(), |mut text, byte| {
            write!(text, "{byte:02x}").unwrap();
            text
        });
    format!("{prefix}{digits}")
}

impl Profile {
    /// Test only: replaces the correspondent record of `peer` by a value the
    /// store never writes, as damage on disk would.
    pub(crate) fn damage_correspondent_record_for_tests(&self, peer: &AccountId) {
        pigeon_store::correspondents::plant_row_for_a_test(&self.database, peer, &[2, 1, 0])
            .unwrap();
    }

    /// Test only: replaces the mark that `peer` wrote by a value the store never writes.
    pub(crate) fn damage_heard_from_mark_for_tests(&self, peer: &AccountId) {
        heard_from::plant_row_for_a_test(&self.database, peer, &[9]).unwrap();
    }

    /// Test only: stores the mark that `peer` wrote.
    pub(crate) fn mark_heard_from_for_a_test(&self, peer: &AccountId) {
        heard_from::plant_row_for_a_test(&self.database, peer, &[1]).unwrap();
    }

    /// Test only: whether the mark that `peer` wrote is stored.
    pub(crate) fn heard_from_for_a_test(&self, peer: &AccountId) -> bool {
        heard_from::contains(&self.database, peer).unwrap()
    }

    /// Test only: replaces the contact record of `peer` by bytes the store
    /// never writes.
    pub(crate) fn damage_contact_record_for_tests(&self, peer: &AccountId) {
        pigeon_store::contacts::plant_bytes_for_a_test(
            &self.database,
            &record_name("contact.v1.", peer),
            b"not a contact",
        )
        .unwrap();
    }

    /// Test only: deletes the contact `peer`, which leaves its tombstone, and puts its contact
    /// record and its correspondent record back beside it, which the store never writes.
    pub(crate) fn hold_beside_a_tombstone_for_tests(&self, peer: &AccountId) {
        let name = record_name("contact.v1.", peer);
        let stored = self.database.get(&name).unwrap().unwrap();
        self.delete_contact(peer).unwrap();
        pigeon_store::contacts::plant_bytes_for_a_test(&self.database, &name, &stored).unwrap();
        pigeon_store::correspondents::add_for_a_test(&self.database, peer).unwrap();
    }

    /// Test only: replaces the profile held for the contact `peer` by bytes the
    /// store never writes.
    pub(crate) fn damage_contact_profile_record_for_tests(&self, peer: &AccountId) {
        self.database
            .put(&record_name("contact.profile.v1.", peer), b"not a profile")
            .unwrap();
    }
}

#[test]
fn a_profile_with_no_contact_carries_nothing() {
    let owner = Owner::new();
    assert_eq!(owner.carried(), (Vec::new(), 0));
}

#[test]
fn a_contact_that_is_not_a_correspondent_is_not_carried() {
    let owner = Owner::new();
    let friend = owner.contact(ALICE_SEED);
    let stranger = owner.contact(BOB_SEED);
    owner.profile.add_correspondent_crypto(&friend).unwrap();

    let (accounts, skipped) = owner.carried();

    assert_eq!(accounts, vec![*friend.as_bytes()]);
    assert!(!accounts.contains(stranger.as_bytes()));
    assert_eq!(skipped, 0, "a stranger is left out, not damaged");
}

/// How an account was accepted and whether it wrote stay on this device: the set that leaves it
/// names the account and nothing else.
#[test]
fn the_provisioning_is_the_same_for_every_way() {
    for way in 1..=4 {
        for wrote in [false, true] {
            let owner = Owner::new();
            let friend = owner.contact(ALICE_SEED);
            plant_row_for_a_test(&owner.profile.database, &friend, &[2, way]).unwrap();
            if wrote {
                owner.profile.mark_heard_from_for_a_test(&friend);
            }
            assert_eq!(owner.profile.heard_from_for_a_test(&friend), wrote);

            assert_eq!(owner.carried(), (vec![*friend.as_bytes()], 0), "way {way}");
        }
    }
}

#[test]
fn a_correspondent_without_a_contact_is_not_carried() {
    let owner = Owner::new();
    let unknown = account_id_of(ALICE_SEED);
    owner.profile.add_correspondent_crypto(&unknown).unwrap();

    assert_eq!(owner.carried(), (Vec::new(), 0));
}

#[test]
fn a_malformed_correspondent_record_is_not_carried_and_is_reported() {
    let owner = Owner::new();
    let damaged = owner.contact(ALICE_SEED);
    let sound = owner.contact(BOB_SEED);
    owner.profile.add_correspondent_crypto(&sound).unwrap();
    owner
        .profile
        .damage_correspondent_record_for_tests(&damaged);

    let (accounts, skipped) = owner.carried();

    assert_eq!(accounts, vec![*sound.as_bytes()]);
    assert_eq!(skipped, 1);
}

#[test]
fn a_malformed_contact_record_is_not_carried_and_is_reported() {
    let owner = Owner::new();
    let sound = owner.contact(BOB_SEED);
    owner.profile.add_correspondent_crypto(&sound).unwrap();
    let damaged = account_id_of(ALICE_SEED);
    owner.profile.add_correspondent_crypto(&damaged).unwrap();
    owner.profile.damage_contact_record_for_tests(&damaged);

    let (accounts, skipped) = owner.carried();

    assert_eq!(accounts, vec![*sound.as_bytes()]);
    assert_eq!(skipped, 1);
}

#[test]
fn the_own_account_is_never_carried() {
    let owner = Owner::new();
    let own = owner.contact(OWNER_SEED);
    assert_eq!(&own, owner.profile.account_id());
    owner.profile.add_correspondent_crypto(&own).unwrap();

    assert_eq!(owner.carried(), (Vec::new(), 0));
}

#[test]
fn the_carried_accounts_are_strictly_ascending_whatever_the_order_they_were_accepted_in() {
    let owner = Owner::new();
    for seed in [CAROL_SEED, ALICE_SEED, BOB_SEED] {
        let account = owner.contact(seed);
        owner.profile.add_correspondent_crypto(&account).unwrap();
    }

    let (accounts, skipped) = owner.carried();

    assert_eq!(accounts.len(), 3);
    assert!(accounts.is_sorted_by(|left, right| left < right));
    assert_eq!(skipped, 0);
}

/// A correspondent that is a contact, accepted as the user would.
fn correspondent(owner: &Owner, seed: &[u8; 64]) -> AccountId {
    let account = owner.contact(seed);
    owner.profile.add_correspondent_crypto(&account).unwrap();
    account
}

#[test]
fn a_verified_or_changed_contact_is_not_carried_and_is_counted() {
    let owner = Owner::new();
    let plain = correspondent(&owner, ALICE_SEED);
    let verified = correspondent(&owner, BOB_SEED);
    let changed = correspondent(&owner, CAROL_SEED);
    let verified_and_changed = correspondent(&owner, DAVID_SEED);
    owner
        .profile
        .set_trust_state_for_tests(&verified, true, None, None);
    let key = pq_key_of(OWNER_SEED);
    owner
        .profile
        .set_trust_state_for_tests(&changed, false, Some(&key), None);
    owner
        .profile
        .set_trust_state_for_tests(&verified_and_changed, true, Some(&key), None);

    let (accounts, skipped) = owner.carried();

    assert_eq!(accounts, vec![*plain.as_bytes()]);
    assert_eq!(skipped, 3, "each excluded contact is counted, never silent");
}

#[test]
fn a_contact_with_an_acknowledged_change_is_not_carried_and_is_counted() {
    let owner = Owner::new();
    let acknowledged = correspondent(&owner, ALICE_SEED);
    let key = pq_key_of(OWNER_SEED);
    owner
        .profile
        .set_trust_state_for_tests(&acknowledged, true, None, Some(&key));

    assert_eq!(owner.carried(), (Vec::new(), 1));
}

#[test]
fn a_malformed_trust_record_is_not_carried_and_is_counted() {
    let owner = Owner::new();
    let damaged = correspondent(&owner, ALICE_SEED);
    let sound = correspondent(&owner, BOB_SEED);
    owner.profile.damage_trust_record_for_tests(&damaged);

    let (accounts, skipped) = owner.carried();

    assert_eq!(accounts, vec![*sound.as_bytes()]);
    assert_eq!(skipped, 1);
}

#[test]
fn a_trust_record_of_a_contact_that_is_not_a_correspondent_is_not_counted() {
    let owner = Owner::new();
    let stranger = owner.contact(ALICE_SEED);
    owner
        .profile
        .set_trust_state_for_tests(&stranger, true, None, None);

    assert_eq!(owner.carried(), (Vec::new(), 0));
}

#[test]
fn the_sdk_names_of_the_correspondent_entries_write_and_read_the_same_record() {
    let owner = Owner::new();
    let friend = owner.contact(ALICE_SEED);
    let stranger = owner.contact(BOB_SEED);
    let sdk_friend = crate::identifiers::AccountId::from_crypto(friend);
    let sdk_stranger = crate::identifiers::AccountId::from_crypto(stranger);
    assert!(!owner.profile.is_correspondent(&sdk_friend).unwrap());

    owner.profile.add_correspondent(&sdk_friend).unwrap();

    assert!(owner.profile.is_correspondent(&sdk_friend).unwrap());
    assert!(owner.profile.is_correspondent_crypto(&friend).unwrap());
    assert!(!owner.profile.is_correspondent(&sdk_stranger).unwrap());
}
