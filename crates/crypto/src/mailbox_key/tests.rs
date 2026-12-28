// SPDX-License-Identifier: AGPL-3.0-only
//! Behaviour of the mailbox key with real `XEdDSA` keys. The frozen vectors are
//! in `tests/it/mailbox_vectors.rs`.

use super::*;
use crate::mailbox_scalar::CurveScalar;
use crate::test_support::assert_zeroize_on_drop;
use pigeon_keys::test_support::{libsignal_accepts, with_group_order_added};
use pigeon_proto::mailbox_v1::MAILBOX_KEYS_DOMAIN;

fn key() -> MailboxKey {
    MailboxKey::generate_for_tests().expect("key")
}

/// Binds the hand-written marker to the real field type, like the other secret
/// types.
#[test]
fn a_mailbox_key_is_zeroize_on_drop_locked_block() {
    const _: fn(MailboxKey) -> CurveScalar = |MailboxKey(scalar)| scalar;
    assert_zeroize_on_drop::<CurveScalar>();
    assert_zeroize_on_drop::<MailboxKey>();
}

#[test]
fn generated_keys_differ_and_have_canonical_public_halves() {
    let first = key();
    let second = key();
    assert_ne!(first.scalar().expose(), second.scalar().expose());
    let public = first.public_key().expect("public key");
    assert_eq!(
        MailboxPublicKey::from_serialized(&public.serialize()),
        Ok(public)
    );
    assert_ne!(public, second.public_key().expect("public key"));
}

#[test]
fn a_signature_verifies_under_its_key_only_and_over_its_message_only() {
    let signer = key();
    let public = signer.public_key().expect("public key");
    let signature = signer
        .sign(MAILBOX_KEYS_DOMAIN, b"registration bytes")
        .expect("sign");
    assert_eq!(
        public.verify(MAILBOX_KEYS_DOMAIN, b"registration bytes", &signature),
        Ok(())
    );
    assert_eq!(
        public.verify(MAILBOX_KEYS_DOMAIN, b"registration byteS", &signature),
        Err(CryptoError::InvalidSignature)
    );
    let other = key().public_key().expect("public key");
    assert_eq!(
        other.verify(MAILBOX_KEYS_DOMAIN, b"registration bytes", &signature),
        Err(CryptoError::InvalidSignature)
    );
}

#[test]
fn signatures_are_randomized_and_both_verify() {
    let signer = key();
    let public = signer.public_key().expect("public key");
    let first = signer.sign(MAILBOX_KEYS_DOMAIN, b"message").expect("sign");
    let second = signer.sign(MAILBOX_KEYS_DOMAIN, b"message").expect("sign");
    assert_ne!(first, second);
    for signature in [first, second] {
        assert_eq!(
            public.verify(MAILBOX_KEYS_DOMAIN, b"message", &signature),
            Ok(())
        );
    }
}

/// The same rule as for device signatures:
/// `s + L` verifies in libsignal but is refused here.
#[test]
fn a_signature_with_the_group_order_added_is_refused() {
    let signer = key();
    let public = signer.public_key().expect("public key");
    let signature = signer
        .sign(MAILBOX_KEYS_DOMAIN, b"challenge")
        .expect("sign");
    let malleated = with_group_order_added(signature.as_bytes()).expect("s < L");
    assert!(libsignal_accepts(
        &public.serialize(),
        &[MAILBOX_KEYS_DOMAIN.as_bytes(), b"challenge"].concat(),
        &malleated
    ));
    assert_eq!(
        public.verify(
            MAILBOX_KEYS_DOMAIN,
            b"challenge",
            &MailboxSignature::from_bytes(&malleated).expect("64 bytes")
        ),
        Err(CryptoError::InvalidSignature)
    );
}

#[test]
fn a_signature_is_exactly_64_bytes() {
    assert_eq!(
        MailboxSignature::from_bytes(&[0; 63]),
        Err(CryptoError::InvalidSignature)
    );
    assert_eq!(
        MailboxSignature::from_bytes(&[0; 65]),
        Err(CryptoError::InvalidSignature)
    );
    assert!(MailboxSignature::from_bytes(&[0; 64]).is_ok());
}

#[test]
fn the_mailbox_id_is_the_hash_of_the_prefix_and_the_public_key() {
    let public = key().public_key().expect("public key");
    let id = public.mailbox_id();
    // Same key, same id; another key, another id.
    assert_eq!(id, public.mailbox_id());
    assert_ne!(id, key().public_key().expect("public key").mailbox_id());
    // The id is of the canonical key bytes, and only of them.
    assert_eq!(mailbox_id_of(&public.serialize()), Ok(id));
}

#[test]
fn a_value_that_is_not_a_canonical_key_has_no_mailbox_id() {
    let public = key().public_key().expect("public key").serialize();
    let mut bit_255_set = public;
    bit_255_set[32] |= 0x80;
    let mut wrong_type = public;
    wrong_type[0] = 0x06;
    let mut trailing = public.to_vec();
    trailing.push(0);
    assert_eq!(
        mailbox_id_of(&bit_255_set),
        Err(IdentityKeyError::NotCanonical)
    );
    assert_eq!(mailbox_id_of(&wrong_type), Err(IdentityKeyError::BadType));
    assert_eq!(mailbox_id_of(&trailing), Err(IdentityKeyError::BadLength));
    assert_eq!(mailbox_id_of(&[]), Err(IdentityKeyError::BadLength));
}

/// ADR 0021 section 2.1, "Logging": the debug form of a public key shows
/// four bytes, never the whole key.
#[test]
fn the_debug_form_of_a_public_key_shows_four_bytes_only() {
    let public = key().public_key().expect("public key");
    let shown = format!("{public:?}");
    let bytes = public.serialize();
    let prefix = format!(
        "{:02x}{:02x}{:02x}{:02x}",
        bytes[0], bytes[1], bytes[2], bytes[3]
    );
    assert_eq!(shown, format!("MailboxPublicKey({prefix}..)"));
}
