// SPDX-License-Identifier: AGPL-3.0-only
//! The receive flow of a first message through the public API
//! only. Read the one-time prekey id, open the message, remove the spent
//! prekey, seal the set again under the root key and open it from the sealed
//! record. Real PQXDH, real Argon2id (256 MiB, one root key for the whole
//! file) and AES-256-GCM: run with `--test-threads=1`.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use crate::support;

use std::sync::LazyLock;

use pigeon_crypto::kdf::UnlockBudget;
use pigeon_crypto::local_protection::{
    PasswordRule, RootKey, UnlockEnvironment, UpgradeGate, create_password_only,
};
use pigeon_crypto::password::Password;
use pigeon_crypto::prekey_batch::generate_one_time_prekeys;
use pigeon_crypto::prekeys::PrivatePrekeys;
use pigeon_crypto::session::first_message_one_time_prekey_id;
use pigeon_platform::memory::{MemInfo, MemoryProbe};
use pigeon_platform::monotonic::ManualMonotonicClock;
use support::{Peer, SEED_V1, SEED_V2, payload_of};

struct NoReading;

impl MemoryProbe for NoReading {
    fn read(&self) -> Option<MemInfo> {
        None
    }
}

/// A clock that never moves; no test of this file advances it.
static STOPPED_CLOCK: LazyLock<ManualMonotonicClock> = LazyLock::new(ManualMonotonicClock::stopped);

fn root_key() -> RootKey {
    let gate = UpgradeGate::new();
    let environment = UnlockEnvironment {
        password_rule: PasswordRule::Mandatory,
        memory: &NoReading,
        clock: &*STOPPED_CLOCK,
        budget: UnlockBudget::DEFAULT,
        upgrade_gate: &gate,
        kdf_cost: pigeon_crypto::kdf::cost::KdfCost::PRODUCTION,
    };
    let password = Password::for_set("pigeon prekey removal test").expect("password");
    create_password_only(&password, &environment)
        .expect("root key")
        .0
}

#[test]
fn a_removed_spent_prekey_stays_removed_in_the_resealed_record_and_cannot_open_a_replay() {
    let root_key = root_key();
    let alice = Peer::of(SEED_V1, 1);
    let bob = Peer::of(SEED_V2, 2);

    // Bob publishes a bundle with one one-time prekey and holds three more.
    let mut published = bob.publish(true);
    let registration_id = published.registration_id;
    let held_ids = published.private.one_time_prekey_ids();
    let (_, more) = generate_one_time_prekeys(3, &|id| held_ids.contains(&id)).unwrap();
    published
        .private
        .add_one_time_prekeys(more)
        .expect("merged");
    let sealed = published.private.seal(&root_key).unwrap();

    let mut alice_session = alice.initiate_to(&bob, &published).unwrap();
    let first = alice.seal_first(&mut alice_session, b"hello bob");

    // 1. Read the id, 2. open, 3. remove and reseal, 4. hand out the plaintext.
    let spent = first_message_one_time_prekey_id(&first).unwrap().unwrap();
    let open = |sealed: &[u8]| {
        PrivatePrekeys::open(&root_key, sealed, registration_id, bob.device_id).unwrap()
    };
    let accept = |prekeys: &PrivatePrekeys| bob.open_first(&alice, prekeys, &Vec::new(), &first);
    let mut on_disk = open(&sealed);
    assert!(on_disk.one_time_prekey_ids().contains(&spent));
    let opened = accept(&open(&sealed)).unwrap();
    assert_eq!(payload_of(&opened), b"hello bob");

    assert!(on_disk.remove_one_time_prekey(spent));
    let resealed = on_disk.seal(&root_key).unwrap();
    assert!(resealed.len() < sealed.len());
    assert!(!open(&resealed).one_time_prekey_ids().contains(&spent));
    assert_eq!(open(&resealed).one_time_prekey_ids().len(), 3);

    // A replay of the first message finds no prekey left to open it.
    assert!(accept(&open(&resealed)).is_err());
    // The removal is idempotent on the sealed record's set.
    assert!(!on_disk.remove_one_time_prekey(spent));
}
