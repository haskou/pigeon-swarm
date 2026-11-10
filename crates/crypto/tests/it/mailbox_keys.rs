// SPDX-License-Identifier: AGPL-3.0-only
//! The mailbox key, the write key and the registration record through the
//! public API with real crypto (card PS-493, ADR 0021 sections 2.1, 2.3, 2.9).
//! The hedged form needs a real root key: the 256 MiB Argon2id of the
//! password-only wrap, made once for the whole file.

// Integration tests are separate crates, so the `allow-*-in-tests` keys of
// `clippy.toml` do not reach their helper functions (PS-111): a failed setup
// is a test failure, so panicking is the right behaviour here.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use crate::support;

use std::sync::LazyLock;

use pigeon_crypto::error::MailboxRegistrationError;
use pigeon_crypto::kdf::UnlockBudget;
use pigeon_crypto::local_protection::{
    PasswordRule, RootKey, UnlockEnvironment, UpgradeGate, create_password_only,
};
use pigeon_crypto::mailbox_key::{MailboxKey, MailboxPublicKey};
use pigeon_crypto::mailbox_registration::{MailboxRegistration, RegistrationOutcome, VersionFloor};
use pigeon_crypto::mailbox_write_key::{MailboxWriteKey, MailboxWritePublicKey};
use pigeon_crypto::password::Password;
use pigeon_platform::memory::{MemInfo, MemoryProbe};
use pigeon_platform::monotonic::ManualMonotonicClock;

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
    let password = Password::for_set("pigeon mailbox keys test").expect("password");
    create_password_only(&password, &environment)
        .expect("root key")
        .0
}

/// One test, one root key: a hedged mailbox, its registration, a rotation and a
/// replay of the old record, as the owner device and a node would run them.
#[test]
fn a_hedged_mailbox_registers_rotates_and_refuses_a_replay_of_the_old_record() {
    let root_key = root_key();
    let clock = support::clock();
    let mailbox_key = MailboxKey::generate(&root_key, &*clock).expect("mailbox key");
    let first_write = MailboxWriteKey::generate(&root_key, &*clock).expect("write key");
    let second_write = MailboxWriteKey::generate(&root_key, &*clock).expect("write key");

    let version_one = MailboxRegistration::sign(
        &mailbox_key,
        1,
        &first_write.public_key().expect("public key"),
    )
    .expect("record");
    assert_eq!(
        version_one.verify(&VersionFloor::Unset),
        Ok(RegistrationOutcome::Newer)
    );
    assert_eq!(
        version_one.mailbox_id(),
        mailbox_key.public_key().expect("public key").mailbox_id()
    );

    // The node stored version 1; the owner rotates the write key.
    let version_two = MailboxRegistration::sign(
        &mailbox_key,
        2,
        &second_write.public_key().expect("public key"),
    )
    .expect("record");
    assert_ne!(
        version_one.write_public_key(),
        version_two.write_public_key()
    );
    assert_eq!(
        version_two.verify(&VersionFloor::Held(&version_one)),
        Ok(RegistrationOutcome::Newer)
    );
    // The same record again changes nothing.
    assert_eq!(
        version_two.verify(&VersionFloor::Held(&version_two)),
        Ok(RegistrationOutcome::Repeat)
    );
    // A replay of the old record cannot bring the old write key back, also
    // after the registration was removed and only the floor remains.
    for floor in [
        VersionFloor::Held(&version_two),
        VersionFloor::Tombstone { highest_version: 2 },
    ] {
        assert_eq!(
            version_one.verify(&floor),
            Err(MailboxRegistrationError::VersionNotAboveFloor)
        );
    }
}

/// With no profile unlocked there is no mailbox key and no write key: the
/// node's stand-ins are public keys and a record whose private halves were
/// dropped inside the crate (ADR 0013 rows 26 and 27, card PS-741). They are
/// independent of each other and verify like real ones.
#[test]
fn stand_ins_made_without_a_profile_are_public_only_independent_and_verify() {
    let first = MailboxPublicKey::stand_in().expect("stand-in");
    let second = MailboxPublicKey::stand_in().expect("stand-in");
    assert_ne!(first.mailbox_id(), second.mailbox_id(), "no id repeats");
    let write = MailboxWritePublicKey::stand_in().expect("stand-in");
    assert_ne!(first.serialize(), write.serialize());
    let record = MailboxRegistration::stand_in().expect("stand-in record");
    assert_eq!(
        record.verify(&VersionFloor::Unset),
        Ok(RegistrationOutcome::Newer)
    );
    assert_ne!(record.mailbox_public_key(), &first);
}

/// A registration is bound to its mailbox key: the owner of another mailbox
/// cannot register the id of the first one (ADR 0021 section 2.1, "Self-certifying id").
#[test]
fn a_record_cannot_be_made_for_an_id_without_its_mailbox_key() {
    let owner = MailboxKey::generate_for_tests().expect("mailbox key");
    let squatter = MailboxKey::generate_for_tests().expect("mailbox key");
    let write = MailboxWriteKey::generate_for_tests()
        .expect("write key")
        .public_key()
        .expect("public key");
    let honest = MailboxRegistration::sign(&owner, 1, &write).expect("record");
    let by_squatter = MailboxRegistration::sign(&squatter, 1, &write).expect("record");
    assert_ne!(honest.mailbox_id(), by_squatter.mailbox_id());
    // The squatter's signature presented under the owner's key does not verify.
    let forged = MailboxRegistration::from_parts(
        &honest.mailbox_public_key().serialize(),
        1,
        &write.serialize(),
        by_squatter.signature().as_bytes(),
    )
    .expect("well-formed");
    assert_eq!(
        forged.verify(&VersionFloor::Unset),
        Err(MailboxRegistrationError::InvalidSignature)
    );
}
