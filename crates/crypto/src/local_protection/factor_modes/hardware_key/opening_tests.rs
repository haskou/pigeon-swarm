// SPDX-License-Identifier: AGPL-3.0-only
//! What a set-up stored opens again, and only as a whole: the password, both
//! halves of the key and the ciphertext.

use pigeon_platform::keystore::KeyLossReason;

use super::tests::{
    PASSWORD, SEED, SET_UPS, create_new, environment, for_set, move_onto_a_new_key, open,
    password_only_profile,
};
use super::*;
use crate::clock::tests::clock_at_millis;
use crate::factor::FactorError;
use crate::factor::test_chip::TestChip;
use crate::factor::test_chip::{Fault, HYBRID, Parts};
use crate::local_protection::UpgradeGate;
use crate::local_protection::database_key::open_database_key;
use crate::local_protection::factor_modes::{FactorAccess, change_password_with_factor_ungated};
use crate::local_protection::format::KeySource;
use crate::local_protection::protection::{ProtectionLevel, UnlockMode};

const CLOSED: Option<LocalProtectionError> = Some(LocalProtectionError::WrongPasswordOrFactor);
pub(super) const KEY_REJECTED: Option<LocalProtectionError> = Some(LocalProtectionError::Factor(
    FactorError::KeyLost(KeyLossReason::KeyRejected),
));

#[test]
fn both_set_ups_store_what_opens_the_same_root_key_again() {
    for (name, set_up) in SET_UPS {
        let chip = TestChip::good();
        let stored = set_up(&chip).expect(name);
        assert_eq!(chip.calls(), (1, 2), "{name}: one key, asked twice");
        assert_eq!(stored.wrap.factor_kind_id(), HYBRID.id(), "{name}");

        // Another run of the program: only the stored bytes are left.
        let chip = TestChip::good();
        let opened = open(&stored.wrap, PASSWORD, &chip, &stored.locator).expect(name);
        assert!(opened.same_as(&stored.root_key), "{name}");
        assert_eq!(chip.calls(), (0, 1), "{name}: an unlock asks once");
        let wrong = open(&stored.wrap, "another password", &chip, &stored.locator);
        assert_eq!(wrong.err(), CLOSED, "{name}: the password still counts");
    }
}

#[test]
fn a_new_root_key_is_reported_as_held_by_hardware_with_a_password() {
    let gate = UpgradeGate::new();
    let (_, wrap, protection, _) = create_with_new_hardware_key_ungated(
        &for_set(),
        &TestChip::good(),
        &Seed::from_provisioning(SEED).expect("canonical"),
        &clock_at_millis(1_792_800_000_000),
        &environment(&gate),
    )
    .expect("a new root key");
    assert_eq!(protection.level(), ProtectionLevel::Hardware);
    assert_eq!(protection.mode(), UnlockMode::Password);
    assert_eq!(wrap.claimed_protection().level(), ProtectionLevel::Hardware);
}

/// The move names the two wraps it was checked against, keeps the root key and
/// carries the memory and the `pinned` flag of the wrap it replaces.
#[test]
fn a_move_names_what_it_replaces_and_carries_its_parameters() {
    let profile = password_only_profile();
    let moved = move_onto_a_new_key(&profile, &TestChip::good()).expect("the move");
    assert_eq!(moved.replaced().to_bytes(), profile.wrap.to_bytes());
    assert_eq!(
        moved.database_key().to_bytes(),
        profile.database_key.to_bytes()
    );
    let opened = open(moved.wrap(), PASSWORD, &TestChip::good(), moved.locator());
    let opened = opened.expect("the new wrap opens");
    assert!(opened.same_as(&profile.root_key));
    assert!(open_database_key(&opened, moved.database_key()).is_ok());
    let parameters = |wrap: &WrappedRootKey| match wrap.0.key_source {
        KeySource::Password(header) => (header.memory_kib(), wrap.0.pinned),
        KeySource::NoPassword(_) => panic!("a password wrap"),
    };
    assert_eq!(parameters(moved.wrap()), parameters(&profile.wrap));
}

/// Half by half: another P-256 key, another ML-KEM key or another ciphertext,
/// each alone beside the two right parts, opens nothing. The other parts come
/// from a real key of a second set-up, and the chip reports no error.
#[test]
fn one_changed_part_of_the_key_alone_leaves_the_wrap_closed() {
    let stored = create_new(&TestChip::good()).expect("a set-up");
    let second = create_new(&TestChip::good()).expect("another set-up");
    let (right, other) = (Parts::of(&stored.locator), Parts::of(&second.locator));
    let mut wrong_ecdh = right.clone();
    wrong_ecdh.ecdh_key_file.clone_from(&other.ecdh_key_file);
    let mut wrong_kem = right.clone();
    wrong_kem.kem_key_file.clone_from(&other.kem_key_file);
    let mut wrong_ciphertext = right.clone();
    wrong_ciphertext.ciphertext.clone_from(&other.ciphertext);
    let mut first_bit = right.clone();
    first_bit.ciphertext[0] ^= 1;
    let mut last_bit = right.clone();
    last_bit.ciphertext[1567] ^= 1;
    for (name, parts) in [
        ("another P-256 key", wrong_ecdh),
        ("another ML-KEM key", wrong_kem),
        ("another ciphertext", wrong_ciphertext),
        ("one bit in the first ciphertext byte", first_bit),
        ("one bit in the last ciphertext byte", last_bit),
        ("another key", other),
    ] {
        let chip = TestChip::good();
        let result = open(&stored.wrap, PASSWORD, &chip, &parts.locator());
        assert_eq!(result.err(), CLOSED, "{name}");
        assert_eq!(chip.calls(), (0, 1), "{name}: the chip gave a result");
    }
    let chip = TestChip::good();
    assert!(open(&stored.wrap, PASSWORD, &chip, &right.locator()).is_ok());
}

/// A half that is all zero or repeated at an unlock is a fault of the adapter,
/// before the password is derived; the profile is not lost.
#[test]
fn a_faulty_result_at_an_unlock_is_a_temporary_failure() {
    let stored = create_new(&TestChip::good()).expect("a set-up");
    for fault in [
        Fault::ZeroEcdh,
        Fault::ZeroKem,
        Fault::EcdhTwice,
        Fault::KemTwice,
        Fault::Written(31, 33),
    ] {
        let chip = TestChip::new(fault);
        let result = open(&stored.wrap, PASSWORD, &chip, &stored.locator);
        assert_eq!(
            result.err(),
            Some(super::fault_tests::ADAPTER_FAULT),
            "{fault:?}"
        );
    }
    assert!(open(&stored.wrap, PASSWORD, &TestChip::good(), &stored.locator).is_ok());
}

/// A locator that is cut, longer or empty is key loss (restore from the seed),
/// and the chip is never asked with a part of it.
#[test]
fn a_malformed_locator_at_an_unlock_never_reaches_the_chip() {
    let stored = create_new(&TestChip::good()).expect("a set-up");
    let whole = stored.locator.bytes().to_vec();
    for bytes in [
        Vec::new(),
        whole[..1568].to_vec(),
        whole[..whole.len() - 1].to_vec(),
        [whole.as_slice(), &[0]].concat(),
    ] {
        let chip = TestChip::good();
        let length = bytes.len();
        let result = open(&stored.wrap, PASSWORD, &chip, &KeyLocator::new(bytes));
        assert_eq!(result.err(), KEY_REJECTED, "{length} bytes");
        assert_eq!(chip.calls(), (0, 0), "{length} bytes");
    }
}

/// The locator a set-up returns is the one encoding of its parts and ends with
/// the check of the bytes before it.
#[test]
fn both_set_ups_return_a_locator_with_the_check_of_its_body() {
    for (name, set_up) in SET_UPS {
        let stored = set_up(&TestChip::good()).expect(name);
        let read = HybridLocator::decode(&stored.locator, locator_check);
        assert!(read.is_ok(), "{name}");
        let (body, check) = stored.locator.bytes().split_last_chunk().expect("a check");
        assert_eq!(*check, locator_check(body), "{name}");
    }
}

/// One changed bit in a file on the disk is told apart from a wrong password,
/// and the chip never sees the damaged part.
#[test]
fn a_damaged_locator_at_an_unlock_is_key_loss_and_never_reaches_the_chip() {
    let stored = create_new(&TestChip::good()).expect("a set-up");
    let whole = stored.locator.bytes();
    for at in [0, 1567, 1568, 1570, 1602, whole.len() - 33, whole.len() - 1] {
        let mut bytes = whole.to_vec();
        bytes[at] ^= 1;
        let chip = TestChip::good();
        let result = open(&stored.wrap, PASSWORD, &chip, &KeyLocator::new(bytes));
        assert_eq!(result.err(), KEY_REJECTED, "byte {at}");
        assert_eq!(chip.calls(), (0, 0), "byte {at}");
    }
}

/// Two set-ups share nothing the chip or the wrap is opened with.
#[test]
fn two_set_ups_have_different_keys_and_ciphertexts() {
    let [first, second] = [(); 2].map(|()| {
        let stored = create_new(&TestChip::good()).expect("a set-up");
        Parts::of(&stored.locator)
    });
    assert_ne!(first.ciphertext, second.ciphertext);
    assert_ne!(first.ecdh_key_file, second.ecdh_key_file);
    assert_ne!(first.kem_key_file, second.kem_key_file);
}

/// A new password keeps the key: no key is made, and the same locator opens
/// the new wrap with the new password only.
#[test]
fn a_password_change_keeps_the_key_and_its_locator() {
    let stored = create_new(&TestChip::good()).expect("a set-up");
    let (gate, chip) = (UpgradeGate::new(), TestChip::good());
    let new_password = "another hardware password";
    let changed = change_password_with_factor_ungated(
        &stored.wrap,
        &Password::for_unlock(PASSWORD).expect("a valid test password"),
        &Password::for_set(new_password).expect("a valid test password"),
        FactorAccess::new(&chip, &stored.locator),
        &environment(&gate),
    )
    .expect("the change");
    assert_eq!(chip.calls(), (0, 1), "no new key");
    let opened = open(&changed, new_password, &TestChip::good(), &stored.locator);
    assert!(opened.expect("opens").same_as(&stored.root_key));
    let old = open(&changed, PASSWORD, &TestChip::good(), &stored.locator);
    assert_eq!(old.err(), CLOSED);
}
