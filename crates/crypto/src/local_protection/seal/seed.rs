// SPDX-License-Identifier: AGPL-3.0-only
//! The sealed seed (part of [`super`]; ADR 0001 section 2.5 \[A27\]).

use zeroize::Zeroizing;

use super::super::RootKey;
use super::super::format::{NONCE_LEN, TAG_LEN};
use super::super::key_material::RootKeyUse;
use super::super::seed_wrap::SeedUse;
use super::{decrypt_in_place, encrypt_in_place};
use crate::account::ACCOUNT_ID_LEN;
use crate::error::LocalProtectionError;
use crate::seed::SEED_LEN;

/// The purpose string of a sealed seed (ADR 0001 section 2.3 \[A4\], \[A27\]).
pub(in super::super) const SEED_AAD: &[u8] = b"pigeon.store.seed.v1";
/// Length of the AAD: purpose, version, account id.
pub(in super::super) const SEED_AAD_LEN: usize = SEED_AAD.len() + 1 + ACCOUNT_ID_LEN;
/// A sealed seed and its tag.
pub(in super::super) const SEALED_SEED_LEN: usize = SEED_LEN + TAG_LEN;

/// The AAD of a sealed seed: purpose string, the format `version` of the record,
/// then the account id.
pub(in super::super) fn seed_aad(
    version: u8,
    account_id: &[u8; ACCOUNT_ID_LEN],
) -> [u8; SEED_AAD_LEN] {
    let mut aad = [0_u8; SEED_AAD_LEN];
    aad[..SEED_AAD.len()].copy_from_slice(SEED_AAD);
    aad[SEED_AAD.len()] = version;
    aad[SEED_AAD.len() + 1..].copy_from_slice(account_id);
    aad
}

/// Seals the 64 bytes of a seed block, for `seed_wrap.rs` alone: the [`SeedUse`]
/// permission only that file can make, and it is the one file that receives the
/// bytes of the block. The buffer is wiped, so a failure part-way leaves no
/// plaintext behind.
///
/// # Errors
///
/// [`LocalProtectionError::Internal`] (unreachable in practice).
pub(in super::super) fn seal_seed(
    permission: SeedUse,
    root_key: &RootKey,
    version: u8,
    account_id: &[u8; ACCOUNT_ID_LEN],
    seed_bytes: &[u8; SEED_LEN],
    nonce: &[u8; NONCE_LEN],
) -> Result<[u8; SEALED_SEED_LEN], LocalProtectionError> {
    let mut sealed = Zeroizing::new([0_u8; SEALED_SEED_LEN]);
    let (body, tag) = sealed.split_at_mut(SEED_LEN);
    body.copy_from_slice(seed_bytes);
    tag.copy_from_slice(&encrypt_in_place(
        &root_key.aead_key(RootKeyUse::Seed(permission)),
        nonce,
        &seed_aad(version, account_id),
        body,
    )?);
    Ok(*sealed)
}

/// Opens a sealed seed in place, for `seed_wrap.rs` alone: the ciphertext body
/// is copied into `plaintext`, the new seed's locked block, decrypted there and
/// the tag verified. Nothing is returned by value; on a bad tag the caller
/// drops, and so wipes, the block.
///
/// # Errors
///
/// [`LocalProtectionError::WrongPasswordOrFactor`] when the tag does not verify.
pub(in super::super) fn open_seed(
    permission: SeedUse,
    root_key: &RootKey,
    version: u8,
    account_id: &[u8; ACCOUNT_ID_LEN],
    nonce: &[u8],
    sealed: &[u8; SEALED_SEED_LEN],
    plaintext: &mut [u8; SEED_LEN],
) -> Result<(), LocalProtectionError> {
    let (body, tag) = sealed.split_at(SEED_LEN);
    plaintext.copy_from_slice(body);
    decrypt_in_place(
        &root_key.aead_key(RootKeyUse::Seed(permission)),
        nonce,
        &seed_aad(version, account_id),
        plaintext,
        tag,
    )
}
