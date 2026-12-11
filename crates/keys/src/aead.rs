// SPDX-License-Identifier: AGPL-3.0-only
//! AES-256-GCM, libsignal's own implementation (`signal_crypto`, ADR 0001
//! section 2.8), under two purpose keys: the [`ObjectKey`] of a history object
//! (ADR 0019) and the [`WrapKey`] of a local-protection record (ADR 0013
//! section 3.3 row 6). Each function takes its own key type, so a key of one
//! purpose never seals or opens under the other, and no function takes raw
//! key bytes.
//!
//! Every call encrypts or decrypts in place: the caller owns the buffer, so a
//! plaintext lives only in the block the caller wipes. An open writes the
//! unauthenticated bytes before the tag is checked; on an error the caller
//! drops (and wipes) its block without reading it.

use pigeon_crypto_base::secret::Secret;
use signal_crypto::{Aes256GcmDecryption, Aes256GcmEncryption};
use zeroize::ZeroizeOnDrop;

use crate::error::KeysError;

/// Length of an AES-256 key.
pub const KEY_LEN: usize = 32;

/// Length of an AES-GCM nonce.
pub const NONCE_LEN: usize = 12;

/// Length of an AES-GCM tag.
pub const TAG_LEN: usize = 16;

/// The AES-256-GCM key of one history object, in zeroizing heap storage. No
/// `Debug`, `Clone`, `PartialEq`, `Serialize` or `From<[u8; 32]>`.
pub struct ObjectKey(pub(crate) Secret<[u8; KEY_LEN]>);

impl ZeroizeOnDrop for ObjectKey {}

impl ObjectKey {
    /// The key of `secret`, taken by value: the caller derives it into a
    /// zeroizing block in place and hands the block over.
    #[must_use]
    pub fn new(secret: Secret<[u8; KEY_LEN]>) -> Self {
        Self(secret)
    }
}

/// The AES-256-GCM key of one local-protection wrap, in zeroizing heap
/// storage. No `Debug`, `Clone`, `PartialEq`, `Serialize` or `From<[u8; 32]>`.
pub struct WrapKey(Secret<[u8; KEY_LEN]>);

impl ZeroizeOnDrop for WrapKey {}

impl WrapKey {
    /// The key of `secret`, taken by value: the caller derives or copies it
    /// into a zeroizing block in place and hands the block over.
    #[must_use]
    pub fn new(secret: Secret<[u8; KEY_LEN]>) -> Self {
        Self(secret)
    }
}

/// Encrypts `body` in place under `key` and returns the tag.
///
/// # Errors
///
/// [`KeysError::Internal`] if `signal_crypto` refuses the key or nonce, which
/// their types rule out; `body` is untouched then.
pub fn seal_object(
    key: &ObjectKey,
    nonce: &[u8; NONCE_LEN],
    aad: &[u8],
    body: &mut [u8],
) -> Result<[u8; TAG_LEN], KeysError> {
    seal(&key.0, nonce, aad, body)
}

/// Decrypts `body` in place under `key` and verifies `tag`.
///
/// # Errors
///
/// [`KeysError::DecryptionFailed`] if the tag does not verify (`body` then
/// holds unauthenticated bytes), [`KeysError::Internal`] if `signal_crypto`
/// refuses the key or nonce.
pub fn open_object(
    key: &ObjectKey,
    nonce: &[u8; NONCE_LEN],
    aad: &[u8],
    body: &mut [u8],
    tag: &[u8; TAG_LEN],
) -> Result<(), KeysError> {
    open(&key.0, nonce, aad, body, tag)
}

/// Encrypts `body` in place under `key` and returns the tag.
///
/// # Errors
///
/// As [`seal_object`].
pub fn seal_wrap(
    key: &WrapKey,
    nonce: &[u8; NONCE_LEN],
    aad: &[u8],
    body: &mut [u8],
) -> Result<[u8; TAG_LEN], KeysError> {
    seal(&key.0, nonce, aad, body)
}

/// Decrypts `body` in place under `key` and verifies `tag`.
///
/// # Errors
///
/// As [`open_object`].
pub fn open_wrap(
    key: &WrapKey,
    nonce: &[u8; NONCE_LEN],
    aad: &[u8],
    body: &mut [u8],
    tag: &[u8; TAG_LEN],
) -> Result<(), KeysError> {
    open(&key.0, nonce, aad, body, tag)
}

/// The one AES-256-GCM encrypt of the crate. The cipher is built before
/// `body` is touched.
fn seal(
    key: &Secret<[u8; KEY_LEN]>,
    nonce: &[u8; NONCE_LEN],
    aad: &[u8],
    body: &mut [u8],
) -> Result<[u8; TAG_LEN], KeysError> {
    let mut encryption =
        Aes256GcmEncryption::new(key.expose(), nonce, aad).map_err(|_| KeysError::Internal)?;
    encryption.encrypt(body);
    Ok(encryption.compute_tag())
}

/// The one AES-256-GCM decrypt of the crate.
fn open(
    key: &Secret<[u8; KEY_LEN]>,
    nonce: &[u8; NONCE_LEN],
    aad: &[u8],
    body: &mut [u8],
    tag: &[u8; TAG_LEN],
) -> Result<(), KeysError> {
    let mut decryption =
        Aes256GcmDecryption::new(key.expose(), nonce, aad).map_err(|_| KeysError::Internal)?;
    decryption.decrypt(body);
    decryption
        .verify_tag(tag)
        .map_err(|_| KeysError::DecryptionFailed)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The `ZeroizeOnDrop` markers are hand-written, so this binds the field
    /// types: if a field stops being a `Secret<[u8; 32]>` (the zeroizing heap
    /// block) this does not compile.
    #[test]
    fn both_purpose_keys_are_zeroize_on_drop_heap_storage() {
        fn assert_zeroize_on_drop<T: ZeroizeOnDrop>() {}
        const _: fn(ObjectKey) -> Secret<[u8; KEY_LEN]> = |ObjectKey(secret)| secret;
        const _: fn(WrapKey) -> Secret<[u8; KEY_LEN]> = |WrapKey(secret)| secret;
        assert_zeroize_on_drop::<Secret<[u8; KEY_LEN]>>();
        assert_zeroize_on_drop::<ObjectKey>();
        assert_zeroize_on_drop::<WrapKey>();
        assert_eq!(size_of::<ObjectKey>(), size_of::<usize>());
        assert_eq!(size_of::<WrapKey>(), size_of::<usize>());
    }

    fn secret(byte: u8) -> Secret<[u8; KEY_LEN]> {
        let mut secret = Secret::zeroed();
        secret.fill_in_place().fill(byte);
        secret
    }

    fn from_hex(text: &str) -> Vec<u8> {
        text.as_bytes()
            .chunks(2)
            .map(|pair| {
                let digits = std::str::from_utf8(pair).expect("ascii");
                u8::from_str_radix(digits, 16).expect("hex")
            })
            .collect()
    }

    /// NIST GCM test case 14 (`gcmEncryptExtIV256`): zero key, zero nonce, one
    /// zero block, no AAD.
    #[test]
    fn a_known_answer_seals_and_opens_under_both_purposes() {
        let nonce = [0_u8; NONCE_LEN];
        let expected_body = from_hex("cea7403d4d606b6e074ec5d3baf39d18");
        let expected_tag = from_hex("d0d1c8a799996bf0265b98b5d48ab919");
        let mut body = [0_u8; 16];
        let tag = seal_object(&ObjectKey::new(secret(0)), &nonce, b"", &mut body).expect("seal");
        assert_eq!(
            (body.to_vec(), tag.to_vec()),
            (expected_body.clone(), expected_tag.clone())
        );
        open_object(&ObjectKey::new(secret(0)), &nonce, b"", &mut body, &tag).expect("open");
        assert_eq!(body, [0_u8; 16]);
        let tag = seal_wrap(&WrapKey::new(secret(0)), &nonce, b"", &mut body).expect("seal");
        assert_eq!((body.to_vec(), tag.to_vec()), (expected_body, expected_tag));
        open_wrap(&WrapKey::new(secret(0)), &nonce, b"", &mut body, &tag).expect("open");
        assert_eq!(body, [0_u8; 16]);
    }

    /// Key byte, AAD, sealed body and tag of one open.
    type Case<'a> = (u8, &'a [u8], [u8; 16], [u8; TAG_LEN]);

    #[test]
    fn a_changed_tag_aad_key_or_body_does_not_open() {
        let nonce = [7_u8; NONCE_LEN];
        let mut body = *b"history object!!";
        let tag = seal_object(&ObjectKey::new(secret(1)), &nonce, b"aad", &mut body).expect("seal");
        let sealed = body;
        let mut flipped_tag = tag;
        flipped_tag[0] ^= 1;
        let mut flipped_body = sealed;
        flipped_body[3] ^= 1;
        let cases: [Case<'_>; 4] = [
            (1, b"aad", sealed, flipped_tag),
            (1, b"aaD", sealed, tag),
            (2, b"aad", sealed, tag),
            (1, b"aad", flipped_body, tag),
        ];
        for (key, aad, mut body, tag) in cases {
            let refused = open_object(&ObjectKey::new(secret(key)), &nonce, aad, &mut body, &tag);
            assert_eq!(refused, Err(KeysError::DecryptionFailed));
        }
        let mut body = sealed;
        let refused = open_wrap(
            &WrapKey::new(secret(1)),
            &[8_u8; NONCE_LEN],
            b"aad",
            &mut body,
            &tag,
        );
        assert_eq!(refused, Err(KeysError::DecryptionFailed));
    }
}
