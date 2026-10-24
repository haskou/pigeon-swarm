// SPDX-License-Identifier: AGPL-3.0-only
//! Behaviour of the mailbox key with real `XEdDSA` keys. The frozen vectors are
//! in `tests/mailbox_vectors.rs`.

use zeroize::ZeroizeOnDrop;

use super::*;
use crate::clock::tests::clock_at_millis;
use crate::curve_key::tests::with_group_order_added;
use crate::mailbox_scalar::CurveScalar;
use crate::secret::Secret;

fn key() -> MailboxKey {
    MailboxKey::generate(None, &clock_at_millis(1_000)).expect("key")
}

/// Binds the hand-written marker to the real field type, like the other secret
/// types.
#[test]
fn a_mailbox_key_is_zeroize_on_drop_heap_storage() {
    fn assert_zeroize_on_drop<T: ZeroizeOnDrop>() {}
    const _: fn(MailboxKey) -> CurveScalar = |key| key.0;
    assert_zeroize_on_drop::<Secret<[u8; 32]>>();
    assert_zeroize_on_drop::<CurveScalar>();
    assert_zeroize_on_drop::<MailboxKey>();
    assert_eq!(size_of::<MailboxKey>(), size_of::<usize>());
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
    let signature = signer.sign(b"registration bytes").expect("sign");
    assert_eq!(public.verify(b"registration bytes", &signature), Ok(()));
    assert_eq!(
        public.verify(b"registration byteS", &signature),
        Err(CryptoError::InvalidSignature)
    );
    let other = key().public_key().expect("public key");
    assert_eq!(
        other.verify(b"registration bytes", &signature),
        Err(CryptoError::InvalidSignature)
    );
}

#[test]
fn signatures_are_randomized_and_both_verify() {
    let signer = key();
    let public = signer.public_key().expect("public key");
    let first = signer.sign(b"message").expect("sign");
    let second = signer.sign(b"message").expect("sign");
    assert_ne!(first, second);
    assert_eq!(public.verify(b"message", &first), Ok(()));
    assert_eq!(public.verify(b"message", &second), Ok(()));
}

/// The same rule as for device signatures (security-lead finding on PS-020):
/// `s + L` verifies in libsignal but is refused here.
#[test]
fn a_signature_with_the_group_order_added_is_refused() {
    let signer = key();
    let public = signer.public_key().expect("public key");
    let signature = signer.sign(b"challenge").expect("sign");
    let malleated = with_group_order_added(signature.as_bytes());
    let libsignal_key = curve_key::to_libsignal(&public.0).expect("key");
    assert!(libsignal_key.verify_signature(b"challenge", &malleated));
    assert_eq!(
        public.verify(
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
