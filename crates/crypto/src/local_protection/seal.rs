// SPDX-License-Identifier: AGPL-3.0-only
//! AES-256-GCM of the root key under the wrap key, and of the database key
//! under the root key (spec §3.3).
//!
//! Through libsignal's own implementation (`signal_crypto::Aes256GcmEncryption`
//! and `Aes256GcmDecryption`, the pinned commit of ADR 0001 section 2.8), so no
//! AEAD crate outside libsignal enters the graph. The nonce is 12 fresh random
//! bytes per wrap; every wrap key is also new per wrap (fresh Argon2 or HKDF
//! salt), so a nonce collision could not repeat a (key, nonce) pair anyway.
//!
//! Decryption writes the plaintext straight into the [`RootKey`]'s zeroizing
//! block and verifies the tag before the key is returned; on a bad tag the
//! block is dropped, and so wiped, before the error leaves. Not wiped, and not
//! reachable from outside: the AES key schedule and the GHASH state inside
//! `signal_crypto` (no `Drop`), the same residual class as ADR 0002 section
//! 2.10 R1.

use signal_crypto::{Aes256GcmDecryption, Aes256GcmEncryption};

use super::RootKey;
use super::format::{ROOT_KEY_LEN, TAG_LEN};
use crate::device_auth::SealedKeyOpening;
use crate::error::LocalProtectionError;
use crate::kdf::combine::WRAP_KEY_LEN;
use crate::mailbox_scalar::ScalarOpening;

/// The nonce and sealed-block lengths of a record sealed under the root key,
/// for the in-file openers outside `local_protection`
/// (`mailbox_scalar::CurveScalar::open_sealed`, card PS-741).
pub(crate) use super::format::{NONCE_LEN, SEALED_LEN};

/// Encrypts `root_key` under `wrap_key`, binding `aad`.
///
/// # Errors
///
/// [`LocalProtectionError::Internal`] if libsignal refuses the key or nonce
/// size (fixed here, so unreachable in practice).
pub(super) fn seal(
    wrap_key: &[u8; WRAP_KEY_LEN],
    nonce: &[u8; NONCE_LEN],
    aad: &[u8],
    root_key: &RootKey,
) -> Result<[u8; SEALED_LEN], LocalProtectionError> {
    seal_block(wrap_key, nonce, aad, root_key.expose())
}

/// Decrypts and authenticates a sealed root key.
///
/// # Errors
///
/// [`LocalProtectionError::WrongPasswordOrFactor`] when the tag does not
/// verify (wrong key, or any byte of the AAD, nonce or ciphertext edited).
pub(super) fn open(
    wrap_key: &[u8; WRAP_KEY_LEN],
    nonce: &[u8; NONCE_LEN],
    aad: &[u8],
    sealed: &[u8; SEALED_LEN],
) -> Result<RootKey, LocalProtectionError> {
    let mut root_key = RootKey::zeroed();
    open_block_into(wrap_key, nonce, aad, sealed, root_key.fill_in_place())?;
    Ok(root_key)
}

/// AES-256-GCM of one 32-byte secret block (the root key under a wrap key, or
/// the database key under the root key).
///
/// # Errors
///
/// [`LocalProtectionError::Internal`] (unreachable in practice).
pub(super) fn seal_block(
    key: &[u8; WRAP_KEY_LEN],
    nonce: &[u8; NONCE_LEN],
    aad: &[u8],
    plaintext: &[u8; ROOT_KEY_LEN],
) -> Result<[u8; SEALED_LEN], LocalProtectionError> {
    let mut sealed = [0_u8; SEALED_LEN];
    let (body, tag) = sealed.split_at_mut(ROOT_KEY_LEN);
    body.copy_from_slice(plaintext);
    let mut encryption =
        Aes256GcmEncryption::new(key, nonce, aad).map_err(|_| LocalProtectionError::Internal)?;
    encryption.encrypt(body);
    tag.copy_from_slice(&encryption.compute_tag());
    Ok(sealed)
}

/// Decrypts `sealed` into the caller's zeroizing block `out` and verifies the
/// tag. On an error `out` holds unauthenticated bytes: the caller drops (and
/// so wipes) its block without using it.
///
/// # Errors
///
/// [`LocalProtectionError::WrongPasswordOrFactor`] when the tag does not verify.
pub(super) fn open_block_into(
    key: &[u8; WRAP_KEY_LEN],
    nonce: &[u8; NONCE_LEN],
    aad: &[u8],
    sealed: &[u8; SEALED_LEN],
    out: &mut [u8; ROOT_KEY_LEN],
) -> Result<(), LocalProtectionError> {
    let (body, tag) = sealed.split_at(ROOT_KEY_LEN);
    out.copy_from_slice(body);
    let mut decryption =
        Aes256GcmDecryption::new(key, nonce, aad).map_err(|_| LocalProtectionError::Internal)?;
    decryption.decrypt(out);
    debug_assert_eq!(tag.len(), TAG_LEN);
    decryption
        .verify_tag(tag)
        .map_err(|_| LocalProtectionError::WrongPasswordOrFactor)
}

/// Decrypts `sealed` under `root_key` into the caller's zeroizing block `out`
/// and verifies the tag, for a key type that owns its block outside this
/// module and opens it in its own defining file, so no writable key block
/// leaves that file (`DeviceAuthKey::open_sealed`, card PS-750, security-lead
/// finding R1 on PS-743). The root key bytes stay inside `local_protection`,
/// and the [`SealedKeyOpening`] permission, which only `device_auth.rs` can
/// make, keeps every other module of the crate from opening records sealed
/// under the root key. As for [`open_block_into`], on an error `out` holds
/// unauthenticated bytes and the caller drops (and so wipes) its block
/// without using it.
///
/// # Errors
///
/// [`LocalProtectionError::WrongPasswordOrFactor`] when the tag does not verify.
pub(crate) fn open_under_root_key(
    _permission: SealedKeyOpening,
    root_key: &RootKey,
    nonce: &[u8; NONCE_LEN],
    aad: &[u8],
    sealed: &[u8; SEALED_LEN],
    out: &mut [u8; ROOT_KEY_LEN],
) -> Result<(), LocalProtectionError> {
    open_block_into(root_key.expose(), nonce, aad, sealed, out)
}

/// Decrypts `sealed` under `root_key` into the zeroizing block `out` of a
/// mailbox key or write key scalar, for `mailbox_scalar::CurveScalar::open_sealed`,
/// which opens the key in its own file so no writable block leaves it (card
/// PS-741, security-lead finding R1 on PS-743). The [`ScalarOpening`]
/// permission holds a token that only `mailbox_key.rs` or
/// `mailbox_write_key.rs` can make, so no other module of the crate opens a
/// record sealed under the root key through this function. As for
/// [`open_block_into`], on an error `out` holds unauthenticated bytes and the
/// caller drops (and so wipes) its block without using it.
///
/// # Errors
///
/// [`LocalProtectionError::WrongPasswordOrFactor`] when the tag does not verify.
pub(crate) fn open_scalar_under_root_key(
    _permission: ScalarOpening,
    root_key: &RootKey,
    nonce: &[u8; NONCE_LEN],
    associated_data: &[u8],
    sealed: &[u8; SEALED_LEN],
    out: &mut [u8; ROOT_KEY_LEN],
) -> Result<(), LocalProtectionError> {
    open_block_into(root_key.expose(), nonce, associated_data, sealed, out)
}

#[cfg(test)]
mod tests {
    use super::*;

    const KEY: [u8; WRAP_KEY_LEN] = [0x11; WRAP_KEY_LEN];
    const NONCE: [u8; NONCE_LEN] = [0x22; NONCE_LEN];

    #[test]
    fn a_sealed_root_key_opens_only_with_the_same_key_nonce_and_aad() {
        let root_key = RootKey::generate(None);
        let sealed = seal(&KEY, &NONCE, b"aad", &root_key).expect("seal");
        assert_ne!(
            &sealed[..ROOT_KEY_LEN],
            root_key.expose(),
            "the body is encrypted"
        );
        let opened = open(&KEY, &NONCE, b"aad", &sealed).expect("open");
        assert!(opened.same_as(&root_key));

        let wrong = LocalProtectionError::WrongPasswordOrFactor;
        let mut other_key = KEY;
        other_key[0] ^= 1;
        assert_eq!(open(&other_key, &NONCE, b"aad", &sealed).err(), Some(wrong));
        let mut other_nonce = NONCE;
        other_nonce[11] ^= 1;
        assert_eq!(open(&KEY, &other_nonce, b"aad", &sealed).err(), Some(wrong));
        assert_eq!(open(&KEY, &NONCE, b"aaD", &sealed).err(), Some(wrong));
        for index in [0, ROOT_KEY_LEN - 1, ROOT_KEY_LEN, SEALED_LEN - 1] {
            let mut edited = sealed;
            edited[index] ^= 0x80;
            assert_eq!(
                open(&KEY, &NONCE, b"aad", &edited).err(),
                Some(wrong),
                "{index}"
            );
        }
    }

    fn unhex<const N: usize>(text: &str) -> [u8; N] {
        let bytes: Vec<u8> = (0..text.len())
            .step_by(2)
            .map(|at| u8::from_str_radix(&text[at..at + 2], 16).expect("hex"))
            .collect();
        bytes.try_into().expect("length")
    }

    /// NIST CAVP `gcmDecrypt256.rsp`, the first entry with a 256-bit plaintext,
    /// a 96-bit IV and a non-empty AAD (as transcribed by `BoringSSL` in
    /// `crypto/cipher/test/nist_cavp/aes_256_gcm.txt`, commit 8e5174b1): an
    /// oracle outside libsignal for the exact call shape of the wrap.
    #[test]
    fn seal_and_open_match_the_nist_cavp_aes_256_gcm_vector() {
        let key = unhex::<32>("f0eaf7b41b42f4500635bc05d9cede11a5363d59a6288870f527bcffeb4d6e04");
        let nonce = unhex::<12>("18f316781077a595c72d4c07");
        let aad = unhex::<16>("42cade3a19204b7d4843628c425c2375");
        let plaintext =
            unhex::<32>("400fb5ef32083b3abea957c4f068abad50c8d86bbf9351fa72e7da5171df38f9");
        let expected = unhex::<48>(
            "7a1b61009dce6b7cd4d1ea0203b179f1219dd5ce7407e12ea0a4c56c71bb791b\
             4419180b0b963b7289a4fa3f45c535a3",
        );
        let root_key = RootKey::from_test_bytes(plaintext);
        assert_eq!(seal(&key, &nonce, &aad, &root_key).expect("seal"), expected);
        let opened = open(&key, &nonce, &aad, &expected).expect("open");
        assert!(opened.same_as(&root_key));
    }

    /// The same NIST CAVP file (`aes_256_gcm.txt`), the first entry with a
    /// 256-bit plaintext, a 96-bit IV and a 20-byte AAD: an AAD that is not a
    /// multiple of the 16-byte GHASH block, like the 34- and 20-byte AADs of
    /// the wraps and the 26-byte AAD of the database key (review SL-R-PS021
    /// INFO).
    #[test]
    fn seal_and_open_match_a_cavp_vector_with_a_partial_aad_block() {
        let key = unhex::<32>("c70fcbba915478f66315a15ffc3b11d92c24cbf213cc858f8740713ed9493182");
        let nonce = unhex::<12>("5b413f5dbfccc6a7c65ff5c4");
        let aad = unhex::<20>("ee7b3521f1363c1fcbbb24c2c65f7ecee99d457c");
        let plaintext =
            unhex::<32>("f135e924c57ca538f72c700fb0c9c103a70fc1935797cfe08024397f1c1a8277");
        let expected = unhex::<48>(
            "2ab2d676861b2281d3f740f637c997e25569ec7352e1767ce4c4c9ed5a6ab15a\
             9a4a3febec6413d461f26364b51237f3",
        );
        let root_key = RootKey::from_test_bytes(plaintext);
        assert_eq!(seal(&key, &nonce, &aad, &root_key).expect("seal"), expected);
        let opened = open(&key, &nonce, &aad, &expected).expect("open");
        assert!(opened.same_as(&root_key));
    }
}
