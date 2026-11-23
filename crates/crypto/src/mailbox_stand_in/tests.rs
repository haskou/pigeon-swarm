// SPDX-License-Identifier: AGPL-3.0-only
//! Behaviour of the OS-only stand-in mailbox keys and of the three named
//! stand-ins the node uses, with real `XEdDSA` keys.

use zeroize::ZeroizeOnDrop;

use super::*;
use crate::mailbox_registration::{MailboxRegistration, RegistrationOutcome, VersionFloor};
use crate::random::tests::with_planted_r;

/// Binds the hand-written markers to the real field type, like the other
/// secret types.
#[test]
fn stand_in_keys_are_zeroize_on_drop_heap_storage() {
    fn assert_zeroize_on_drop<T: ZeroizeOnDrop>() {}
    const _: fn(StandInMailboxKey) -> CurvePrivateKey =
        |StandInMailboxKey(private_key)| private_key;
    const _: fn(StandInMailboxWriteKey) -> CurvePrivateKey =
        |StandInMailboxWriteKey(private_key)| private_key;
    assert_zeroize_on_drop::<CurvePrivateKey>();
    assert_zeroize_on_drop::<StandInMailboxKey>();
    assert_zeroize_on_drop::<StandInMailboxWriteKey>();
    assert_eq!(size_of::<StandInMailboxKey>(), size_of::<usize>());
    assert_eq!(size_of::<StandInMailboxWriteKey>(), size_of::<usize>());
}

/// ADR 0013 rows 26 and 27: no profile is unlocked for a stand-in, so its key
/// comes from the operating system generator alone. A planted hedged `R`
/// does not reach it, and each call gives a fresh canonical public key.
#[test]
fn stand_in_public_keys_are_canonical_fresh_and_do_not_use_the_hedged_draw() {
    let (first, second, first_write, second_write) = with_planted_r([0x77; 32], || {
        (
            MailboxPublicKey::stand_in().expect("stand-in"),
            MailboxPublicKey::stand_in().expect("stand-in"),
            MailboxWritePublicKey::stand_in().expect("stand-in"),
            MailboxWritePublicKey::stand_in().expect("stand-in"),
        )
    });
    assert_ne!(first, second);
    assert_ne!(first_write, second_write);
    assert_ne!(first.serialize(), first_write.serialize());
    assert_eq!(
        MailboxPublicKey::from_serialized(&first.serialize()),
        Ok(first)
    );
    assert_eq!(
        MailboxWritePublicKey::from_serialized(&first_write.serialize()),
        Ok(first_write)
    );
}

/// The stand-in registration does the work of a real one (ADR 0021 section
/// 2.5, equal work): its signature verifies under its own mailbox key, as the
/// first registration of an unknown mailbox.
#[test]
fn the_stand_in_registration_verifies_as_a_first_registration() {
    let record = MailboxRegistration::stand_in().expect("stand-in record");
    assert_eq!(
        record.verify(&VersionFloor::Unset),
        Ok(RegistrationOutcome::Newer)
    );
    assert_eq!(
        record.mailbox_id(),
        record.mailbox_public_key().mailbox_id()
    );
    let reread = MailboxRegistration::from_parts(
        &record.mailbox_public_key().serialize(),
        record.version(),
        &record.write_public_key().serialize(),
        record.signature().as_bytes(),
    )
    .expect("canonical parts");
    assert_eq!(reread, record);
}

/// Each stand-in registration has keys of its own, drawn from the operating
/// system generator even under a planted hedged `R`.
#[test]
fn each_stand_in_registration_has_fresh_keys_not_from_the_hedged_draw() {
    let (first, second) = with_planted_r([0x55; 32], || {
        (
            MailboxRegistration::stand_in().expect("stand-in record"),
            MailboxRegistration::stand_in().expect("stand-in record"),
        )
    });
    assert_ne!(first.mailbox_public_key(), second.mailbox_public_key());
    assert_ne!(first.write_public_key(), second.write_public_key());
    assert_ne!(
        first.mailbox_public_key().serialize(),
        first.write_public_key().serialize()
    );
}

/// The stand-in mailbox key signs like a mailbox key, so the stand-in record
/// costs the same check; its signature does not verify under another key.
#[test]
fn a_stand_in_signature_verifies_under_its_own_public_key_only() {
    let key = StandInMailboxKey::generate();
    let public = key.public_key().expect("public key");
    let signature = key.sign(b"registration bytes").expect("sign");
    assert_eq!(public.verify(b"registration bytes", &signature), Ok(()));
    let other = StandInMailboxKey::generate()
        .public_key()
        .expect("public key");
    assert_eq!(
        other.verify(b"registration bytes", &signature),
        Err(CryptoError::InvalidSignature)
    );
}
