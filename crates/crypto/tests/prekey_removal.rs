// SPDX-License-Identifier: AGPL-3.0-only
//! Card PS-444: the receive flow of a first message through the public API
//! only. Read the one-time prekey id, open the message, remove the spent
//! prekey, seal the set again under the root key and open it from the sealed
//! record. Real PQXDH, real Argon2id (256 MiB, one root key for the whole
//! file) and AES-256-GCM: run with `--test-threads=1`.

#![allow(clippy::unwrap_used, clippy::expect_used)]

mod support;

use std::time::Duration;

use pigeon_crypto::account::AccountId;
use pigeon_crypto::device::DeviceId;
use pigeon_crypto::kdf::UnlockBudget;
use pigeon_crypto::local_protection::{
    MonotonicClock, PasswordRule, RootKey, UnlockEnvironment, UpgradeGate, create_password_only,
};
use pigeon_crypto::password::Password;
use pigeon_crypto::prekey_batch::generate_one_time_prekeys;
use pigeon_crypto::prekeys::{PrivatePrekeys, generate_prekeys_with_registration_id};
use pigeon_crypto::registration_id::RegistrationId;
use pigeon_crypto::session::{Session, first_message_one_time_prekey_id};
use pigeon_platform::memory::{MemInfo, MemoryProbe};
use support::{SEED_V1, SEED_V2, clock, identity_of};

struct NoReading;

impl MemoryProbe for NoReading {
    fn read(&self) -> Option<MemInfo> {
        None
    }
}

struct StoppedClock;

impl MonotonicClock for StoppedClock {
    fn now(&self) -> Duration {
        Duration::ZERO
    }
}

fn root_key() -> RootKey {
    let gate = UpgradeGate::new();
    let environment = UnlockEnvironment {
        password_rule: PasswordRule::Mandatory,
        memory: &NoReading,
        clock: &StoppedClock,
        budget: UnlockBudget::DEFAULT,
        upgrade_gate: &gate,
    };
    let password = Password::for_set("pigeon prekey removal test").expect("password");
    create_password_only(&password, &environment)
        .expect("root key")
        .0
}

fn device(id: u8) -> DeviceId {
    DeviceId::new(id).expect("valid device id")
}

#[test]
fn a_removed_spent_prekey_stays_removed_in_the_resealed_record_and_cannot_open_a_replay() {
    let root_key = root_key();
    let alice_identity = identity_of(SEED_V1);
    let bob_identity = identity_of(SEED_V2);
    let alice_account = AccountId::of(&alice_identity.public_key().unwrap());
    let bob_account = AccountId::of(&bob_identity.public_key().unwrap());
    let registration_id = RegistrationId::generate();

    // Bob publishes a bundle with one one-time prekey and holds three more.
    let (bundle, mut held) = generate_prekeys_with_registration_id(
        &bob_identity,
        device(2),
        registration_id,
        clock().as_ref(),
    )
    .unwrap();
    let published = held.one_time_prekey_ids();
    let (_, more) = generate_one_time_prekeys(3, &|id| published.contains(&id)).unwrap();
    held.add_one_time_prekeys(more);
    let sealed = held.seal(&root_key).unwrap();

    let mut alice = Session::initiate_with_registration_id(
        &alice_identity,
        device(1),
        RegistrationId::generate(),
        &bob_account,
        &bundle,
        clock(),
    )
    .unwrap();
    let first = alice.encrypt(b"hello bob").unwrap();

    // 1. Read the id, 2. open, 3. remove and reseal, 4. hand out the plaintext.
    let spent = first_message_one_time_prekey_id(&first).unwrap().unwrap();
    let open = |sealed: &[u8]| {
        PrivatePrekeys::open(&root_key, sealed, registration_id, device(2)).unwrap()
    };
    let accept = |prekeys: &PrivatePrekeys| {
        Session::accept(&bob_identity, prekeys, &alice_account, device(1), clock()).unwrap()
    };
    let mut on_disk = open(&sealed);
    assert!(on_disk.one_time_prekey_ids().contains(&spent));
    let mut bob = accept(&open(&sealed));
    assert_eq!(bob.decrypt(&first).unwrap().as_slice(), b"hello bob");

    assert!(on_disk.remove_one_time_prekey(spent));
    let resealed = on_disk.seal(&root_key).unwrap();
    assert!(resealed.len() < sealed.len());
    assert!(!open(&resealed).one_time_prekey_ids().contains(&spent));
    assert_eq!(open(&resealed).one_time_prekey_ids().len(), 3);

    // A replay of the first message finds no prekey left to open it.
    let mut replay = accept(&open(&resealed));
    assert!(replay.decrypt(&first).is_err());
    // The removal is idempotent on the sealed record's set.
    assert!(!on_disk.remove_one_time_prekey(spent));
}
