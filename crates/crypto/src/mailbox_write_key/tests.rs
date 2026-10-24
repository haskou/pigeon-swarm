// SPDX-License-Identifier: AGPL-3.0-only
//! Behaviour of the write key with real keys.

use zeroize::ZeroizeOnDrop;

use super::*;
use crate::clock::tests::clock_at_millis;
use crate::mailbox_key::MailboxKey;
use crate::mailbox_scalar::CurveScalar;
use crate::secret::Secret;

fn key() -> MailboxWriteKey {
    MailboxWriteKey::generate(None, &clock_at_millis(1_000)).expect("key")
}

#[test]
fn a_write_key_is_zeroize_on_drop_heap_storage() {
    fn assert_zeroize_on_drop<T: ZeroizeOnDrop>() {}
    const _: fn(MailboxWriteKey) -> CurveScalar = |key| key.0;
    assert_zeroize_on_drop::<Secret<[u8; 32]>>();
    assert_zeroize_on_drop::<CurveScalar>();
    assert_zeroize_on_drop::<MailboxWriteKey>();
    assert_eq!(size_of::<MailboxWriteKey>(), size_of::<usize>());
}

#[test]
fn generated_keys_differ_and_have_canonical_public_halves() {
    let first = key();
    let second = key();
    assert_ne!(first.scalar().expose(), second.scalar().expose());
    let public = first.public_key().expect("public key");
    assert_eq!(
        MailboxWritePublicKey::from_serialized(&public.serialize()),
        Ok(public)
    );
    assert_ne!(public, second.public_key().expect("public key"));
}

#[test]
fn a_write_key_and_a_mailbox_key_are_independent_draws() {
    let write = key();
    let mailbox = MailboxKey::generate(None, &clock_at_millis(1_000)).expect("key");
    assert_ne!(write.scalar().expose(), mailbox.scalar().expose());
    assert_ne!(
        write.public_key().expect("public key").serialize(),
        mailbox.public_key().expect("public key").serialize()
    );
}

#[test]
fn a_write_public_key_must_be_canonical() {
    let public = key().public_key().expect("public key").serialize();
    let mut bit_255_set = public;
    bit_255_set[32] |= 0x80;
    assert_eq!(
        MailboxWritePublicKey::from_serialized(&bit_255_set),
        Err(IdentityKeyError::NotCanonical)
    );
    assert_eq!(
        MailboxWritePublicKey::from_serialized(&public[1..]),
        Err(IdentityKeyError::BadLength)
    );
}

#[test]
fn the_debug_form_of_a_public_key_shows_four_bytes_only() {
    let public = key().public_key().expect("public key");
    let bytes = public.serialize();
    let prefix = format!(
        "{:02x}{:02x}{:02x}{:02x}",
        bytes[0], bytes[1], bytes[2], bytes[3]
    );
    assert_eq!(
        format!("{public:?}"),
        format!("MailboxWritePublicKey({prefix}..)")
    );
}
