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
    account::AccountId, clock::Clock, device_auth::DeviceAuthKey, registration_id::RegistrationId,
};

use pigeon_store::correspondents::trust::PqKeyBytes;

use crate::profile::Profile;

const OWNER_SEED: &[u8; 64] = b"0123456789abcdefghijklmnopqrstuvwxyz0123456789abcdefghijklmnopqr";
const ALICE_SEED: &[u8; 64] = b"abcdefghijklmnopqrstuvwxyz0123456789abcdefghijklmnopqrstuvwxyz01";
const BOB_SEED: &[u8; 64] = b"zyxwvutsrqponmlkjihgfedcba9876543210zyxwvutsrqponmlkjihgfedcba98";
const CAROL_SEED: &[u8; 64] = b"carolcarolcarolcarolcarolcarolcarolcarolcarolcarolcarolcarol0123";
const DAVID_SEED: &[u8; 64] = b"daviddaviddaviddaviddaviddaviddaviddaviddaviddaviddaviddavid0123";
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
        let records =
            crate::test_signing::first_records(&account, &device_key, networks, &TestClock)
                .unwrap();
        let account_id = account.account_id().unwrap();
        self.profile
            .accept_contact(&account_id, &records.identity_doc, &records.device_list)
            .unwrap();
        account_id
    }

    /// The account of `seed`, which is no contact of this profile.
    fn account_without_contact(seed: &[u8; 64]) -> AccountId {
        Account::from_seed_bytes(seed, RegistrationId::generate())
            .unwrap()
            .account_id()
            .unwrap()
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
        self.database
            .put(&record_name("correspondent.v1.", peer), &[1, 0])
            .unwrap();
    }

    /// Test only: replaces the contact record of `peer` by bytes the store
    /// never writes.
    pub(crate) fn damage_contact_record_for_tests(&self, peer: &AccountId) {
        self.database
            .put(&record_name("contact.v1.", peer), b"not a contact")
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
    owner.profile.add_correspondent(&friend).unwrap();

    let (accounts, skipped) = owner.carried();

    assert_eq!(accounts, vec![*friend.as_bytes()]);
    assert!(!accounts.contains(stranger.as_bytes()));
    assert_eq!(skipped, 0, "a stranger is left out, not damaged");
}

#[test]
fn a_correspondent_without_a_contact_is_not_carried() {
    let owner = Owner::new();
    let unknown = Owner::account_without_contact(ALICE_SEED);
    owner.profile.add_correspondent(&unknown).unwrap();

    assert_eq!(owner.carried(), (Vec::new(), 0));
}

#[test]
fn a_malformed_correspondent_record_is_not_carried_and_is_reported() {
    let owner = Owner::new();
    let damaged = owner.contact(ALICE_SEED);
    let sound = owner.contact(BOB_SEED);
    owner.profile.add_correspondent(&sound).unwrap();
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
    owner.profile.add_correspondent(&sound).unwrap();
    let damaged = Owner::account_without_contact(ALICE_SEED);
    owner.profile.add_correspondent(&damaged).unwrap();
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
    owner.profile.add_correspondent(&own).unwrap();

    assert_eq!(owner.carried(), (Vec::new(), 0));
}

#[test]
fn the_carried_accounts_are_strictly_ascending_whatever_the_order_they_were_accepted_in() {
    let owner = Owner::new();
    for seed in [CAROL_SEED, ALICE_SEED, BOB_SEED] {
        let account = owner.contact(seed);
        owner.profile.add_correspondent(&account).unwrap();
    }

    let (accounts, skipped) = owner.carried();

    assert_eq!(accounts.len(), 3);
    assert!(accounts.is_sorted_by(|left, right| left < right));
    assert_eq!(skipped, 0);
}

/// The ML-DSA-87 key of the account of `seed`, as the key of another identity.
fn pq_key_of(seed: &[u8; 64]) -> PqKeyBytes {
    *Account::from_seed_bytes(seed, RegistrationId::generate())
        .unwrap()
        .identity_pq()
        .unwrap()
        .public_key()
        .unwrap()
        .as_bytes()
}

/// A correspondent that is a contact, accepted as the user would.
fn correspondent(owner: &Owner, seed: &[u8; 64]) -> AccountId {
    let account = owner.contact(seed);
    owner.profile.add_correspondent(&account).unwrap();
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
    owner
        .profile
        .database
        .put(&record_name("trust.v1.", &damaged), &[1, 1, 0, 0, 0])
        .unwrap();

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
