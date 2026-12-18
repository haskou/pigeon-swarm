// SPDX-License-Identifier: AGPL-3.0-only
//! Counterexamples to the verdict on a served own list, row D17 of the state
//! table (spec section 3.2.1; section 3.10.4 point 4; ADR 0027 section 2.2
//! step 4): the order of the checks, forks, stale lists and a valid jump.
//!
//! Every list here is made by the product's own signers: the first list of an
//! account ([`first_records_for_tests`]) and the one signer of an own list
//! ([`sign_own_list`]) over the join of lists that verified, so each case is a
//! list an honest or a forked device of the account really signs, and no lint
//! expectation is needed. Signatures are real (`XEdDSA` and ML-DSA-87) and every
//! list is read back through [`VerifiedOwnList::verify`].

use std::time::{Duration, SystemTime, UNIX_EPOCH};

use pigeon_crypto::{
    clock::Clock,
    device::DeviceId,
    device_auth::{DeviceAuthKey, DeviceAuthPublicKey},
    identity_records::RecordSigner,
    registration_id::RegistrationId,
    seed::Seed,
};

use super::{AdoptionVerdict, KeepReason, ThisDevice, decide};
use crate::{
    account::Account,
    own_list::{OwnListChange, VerifiedJoin, VerifiedOwnList, granted_for_tests, sign_own_list},
    registration::{first_records_for_tests, network_ids},
};

/// The id every test account gives its first device: this device.
const THIS_ID: u8 = 1;

/// A clock for the prekeys of the first records; no verdict reads it.
struct FixedClock;

impl Clock for FixedClock {
    fn now(&self) -> SystemTime {
        UNIX_EPOCH + Duration::from_hours(500_000)
    }
}

fn new_key() -> DeviceAuthPublicKey {
    DeviceAuthKey::generate_for_tests()
        .unwrap()
        .public_key()
        .unwrap()
}

/// One account of the shared mothers and the key of its first device.
struct Owner {
    account: Account,
    this: DeviceAuthPublicKey,
    first: VerifiedOwnList,
}

impl Owner {
    /// The account of `seed`, whose device 1 signed its first list.
    fn new(seed: Seed) -> Self {
        let account = Account::for_device(
            seed,
            DeviceId::new(THIS_ID).unwrap(),
            RegistrationId::new(7).unwrap(),
        );
        let device_key = DeviceAuthKey::generate_for_tests().unwrap();
        let records = first_records_for_tests(
            &account,
            &device_key,
            network_ids(&[b"public".to_vec()]).unwrap(),
            &FixedClock,
        )
        .unwrap();
        let first = Self::verified(&account, records.device_list);
        Self {
            this: device_key.public_key().unwrap(),
            account,
            first,
        }
    }

    fn verified(account: &Account, bytes: Vec<u8>) -> VerifiedOwnList {
        let identity = account.identity().unwrap();
        let identity_pq = account.identity_pq().unwrap();
        let signer = RecordSigner::new(&identity, &identity_pq).unwrap();
        VerifiedOwnList::verify(bytes, signer.keys()).unwrap()
    }

    /// The list the one signer of the product makes from `list` with
    /// `change`: one version above it.
    fn next(&self, list: &VerifiedOwnList, change: OwnListChange) -> VerifiedOwnList {
        let account_id = self.account.account_id().unwrap();
        let join = VerifiedJoin::of(&account_id, &[list]).unwrap();
        let granted = granted_for_tests(&self.account, change).unwrap();
        let signed = sign_own_list(&self.account, &join, &[], granted).unwrap();
        Self::verified(
            &self.account,
            signed.into_intended().without_exemption().into_bytes(),
        )
    }

    /// Version 2: this device and a linked sibling, both active.
    fn with_sibling(&self) -> (VerifiedOwnList, DeviceAuthPublicKey) {
        let sibling = new_key();
        (
            self.next(&self.first, OwnListChange::ListLinked(sibling)),
            sibling,
        )
    }

    fn this_device(&self) -> ThisDevice {
        ThisDevice::new(self.this, DeviceId::new(THIS_ID).unwrap())
    }
}

fn account_a() -> Owner {
    Owner::new(pigeon_crypto::mothers::seed_a().unwrap())
}

fn account_b() -> Owner {
    Owner::new(pigeon_crypto::mothers::seed_b().unwrap())
}

/// The account check runs before the version check: a list of another
/// account below the held version is refused as another account's, not as an
/// old list.
#[test]
fn a_list_of_another_account_below_the_held_version_is_refused_as_another_accounts() {
    let owner = account_a();
    let (held, _) = owner.with_sibling();
    let attacker = account_b();

    assert_eq!(attacker.first.version(), 1);
    assert_eq!(
        decide(&held, &attacker.first, &owner.this_device()),
        AdoptionVerdict::Keep(KeepReason::OtherAccount)
    );
}

/// The same order at the held version itself: equal versions of two accounts
/// are refused as another account's, not as a fork.
#[test]
fn a_list_of_another_account_at_the_held_version_is_refused_as_another_accounts() {
    let owner = account_a();
    let (held, _) = owner.with_sibling();
    let attacker = account_b();
    let (served, _) = attacker.with_sibling();

    assert_eq!(served.version(), held.version());
    assert_eq!(
        decide(&held, &served, &owner.this_device()),
        AdoptionVerdict::Keep(KeepReason::OtherAccount)
    );
}

/// A revocation of this device is never undone: a newer list of a fork that
/// never saw it lists this device as the active holder of its listing id, and
/// only the superset check refuses it (spec section 3.10.4 point 4: the
/// owner adopts, and the join keeps every tombstone).
#[test]
fn a_newer_fork_that_lost_the_revocation_of_this_device_is_not_adopted() {
    let owner = account_a();
    let (base, _) = owner.with_sibling();
    let held = owner.next(&base, OwnListChange::RemoveThisDevice(owner.this));
    let fork = owner.next(&base, OwnListChange::ListLinked(new_key()));
    let served = owner.next(&fork, OwnListChange::ListLinked(new_key()));

    assert_eq!((held.version(), served.version()), (3, 4));
    assert_eq!(
        decide(&held, &served, &owner.this_device()),
        AdoptionVerdict::Keep(KeepReason::NotSuperset)
    );
}

/// The held list served back by a node (the stale answer an honest node also
/// gives) is kept: every check but the version passes.
#[test]
fn the_held_list_served_back_is_not_adopted() {
    let owner = account_a();
    let (held, _) = owner.with_sibling();
    let served = Owner::verified(&owner.account, held.bytes().to_vec());

    assert_eq!(
        decide(&held, &served, &owner.this_device()),
        AdoptionVerdict::Keep(KeepReason::NotNewer)
    );
}

/// A list two versions ahead that links a device and revokes the sibling, as
/// the account's other devices sign it, is adopted: the superset holds through
/// a new entry and a new tombstone at once.
#[test]
fn a_list_two_versions_ahead_that_links_a_device_and_revokes_the_sibling_is_adopted() {
    let owner = account_a();
    let (held, sibling) = owner.with_sibling();
    let linked = owner.next(&held, OwnListChange::ListLinked(new_key()));
    let served = owner.next(&linked, OwnListChange::RevokeChosen(sibling));

    assert_eq!(served.version(), held.version() + 2);
    assert_eq!(
        decide(&held, &served, &owner.this_device()),
        AdoptionVerdict::Adopt
    );
}
