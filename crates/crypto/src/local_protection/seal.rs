// SPDX-License-Identifier: AGPL-3.0-only
//! The one AES-256-GCM under the root key (spec §3.3), and the one under a wrap
//! key: one typed sealer and one typed opener per kind of record (card PS-863,
//! holder SL-HOLD863 R).
//!
//! | Kind | Sealer takes | AAD built here |
//! | --- | --- | --- |
//! | root key (under the wrap key) | `&RootKey`, `&WrapKey`, `&Wrap` | `Wrap::aad` |
//! | device key | `&DeviceAuthKey`, `RegistrationId` | [`device_key_aad`] |
//! | mailbox, write and received key | the key type, `&MailboxId` | [`scalar::scalar_aad`] |
//! | database key | `&DatabaseKey` | [`database_key_aad`] |
//! | private prekeys | `&PrivatePrekeys` | [`prekeys::prekeys_aad`] |
//! | seed | the block's bytes, for `SeedUse` only | [`seed::seed_aad`] |
//!
//! **No caller chooses a label, an AAD or a plaintext.** The block functions
//! ([`seal_block`], [`open_block_into`]) are private here and the root-key bytes
//! are read only through a [`RootKeyUse`] (`key_material.rs`), so 32 bytes from
//! the operating system cannot be sealed under the AAD of a kind and then opened
//! as an unhedged key of that kind (SL-PS750 F1). A caller passes the nonce only;
//! the builders of the AADs are visible because an AAD is public data and the
//! hedged nonce of a record is bound to it (ADR 0013 section 3.2). An opener takes
//! the record's own version byte, so a later reader still opens an older record
//! (ADR 0012 AG3).
//!
//! Through libsignal's own implementation (`signal_crypto::Aes256GcmEncryption`
//! and `Aes256GcmDecryption`, the pinned commit of ADR 0001 section 2.8), so no
//! AEAD crate outside libsignal enters the graph.
//!
//! A decryption writes straight into the zeroizing block of the key it opens and
//! verifies the tag before the key is returned; on a bad tag the block is
//! dropped, and so wiped, before the error leaves. Not wiped, and not reachable
//! from outside: the AES key schedule and the GHASH state inside `signal_crypto`
//! (no `Drop`), the same residual class as ADR 0002 section 2.10 R1.
//!
//! The content of this file and of its three child modules is held by reviewed
//! digests in `tests/capability_files.txt`: rustc cannot refuse an edit inside
//! them, and a child sees what is private here. The children are this file split
//! by kind of record (the size rule of the handbook).

pub(super) mod prekeys;
pub(crate) mod scalar;
pub(super) mod seed;

use super::RootKey;
use super::database_key::{self, DatabaseKey, DatabaseKeyOpening, WrappedDatabaseKey};
use super::device_key_wrap::{self, WrappedDeviceAuthKey};
use super::format::{NONCE_LEN, ROOT_KEY_LEN, SEALED_LEN, TAG_LEN, Wrap};
use super::hedge_key::HedgeKey;
use super::key_material::RootKeyUse;
use crate::device_auth::{DeviceAuthKey, SealedKeyOpening};
use crate::error::LocalProtectionError;
use crate::kdf::combine::{WRAP_KEY_LEN, WrapKey};
use crate::random;
use crate::registration_id::RegistrationId;

/// The purpose string of a sealed device key (ADR 0001 section 2.3 \[A4\], \[A17\]).
const DEVICE_KEY_AAD: &[u8] = b"pigeon.store.device-auth-key.v1";
/// The purpose string of a wrapped database key (ADR 0001 section 2.3, \[A9\]).
const DATABASE_KEY_AAD: &[u8] = b"pigeon.store.sqlcipher.v1";

/// Length of the AAD of a device key: purpose, version, registration id.
pub(super) const DEVICE_KEY_AAD_LEN: usize = DEVICE_KEY_AAD.len() + 1 + 4;
/// Length of the AAD of a database key: purpose, version.
pub(super) const DATABASE_KEY_AAD_LEN: usize = DATABASE_KEY_AAD.len() + 1;

/// This file's permission to read or write the root-key bytes. Its field is
/// private here, so no other module can name a [`RootKeyUse::Seal`].
pub(super) struct SealUse(());

/// This file's permission to read the bytes of a wrap key
/// (`kdf::combine::WrapKey`); its field is private here.
pub(crate) struct WrapKeyRead(());

/// This file's permission to read the bytes of a database key; its field is
/// private here.
pub(super) struct DatabaseKeyRead(());

/// Encrypts `root_key` under `wrap_key`, binding the fields of `wrap` (its nonce
/// and its AAD).
///
/// # Errors
///
/// [`LocalProtectionError::Internal`] if libsignal refuses the key or nonce
/// size (fixed here, so unreachable in practice).
pub(super) fn seal_root_key(
    wrap_key: &WrapKey,
    wrap: &Wrap,
    root_key: &RootKey,
) -> Result<[u8; SEALED_LEN], LocalProtectionError> {
    seal_block(
        wrap_key.read(WrapKeyRead(())),
        &wrap.nonce,
        &wrap.aad(),
        root_key.read(RootKeyUse::Seal(SealUse(()))),
    )
}

/// Decrypts and authenticates the root key of `wrap`.
///
/// # Errors
///
/// [`LocalProtectionError::WrongPasswordOrFactor`] when the tag does not
/// verify (wrong key, or any byte of the AAD, nonce or ciphertext edited).
pub(super) fn open_root_key(
    wrap_key: &WrapKey,
    wrap: &Wrap,
) -> Result<RootKey, LocalProtectionError> {
    let mut root_key = RootKey::zeroed_for(RootKeyUse::Seal(SealUse(())));
    open_block_into(
        wrap_key.read(WrapKeyRead(())),
        &wrap.nonce,
        &wrap.aad(),
        &wrap.sealed,
        root_key.write(RootKeyUse::Seal(SealUse(()))),
    )?;
    Ok(root_key)
}

/// The nonce of a root-key wrap (ADR 0013 row 6): `S = HK`, `X` = the root key,
/// context `u16 BE len(AAD) ‖ AAD`, from a fresh `R`. Here because `X` is the
/// root-key bytes.
///
/// # Errors
///
/// [`LocalProtectionError::Internal`] (unreachable in practice: the AADs of a
/// wrap are short).
pub(super) fn root_key_wrap_nonce(
    root_key: &RootKey,
    hedge_key: &HedgeKey,
    associated_data: &[u8],
    nonce: &mut [u8; NONCE_LEN],
) -> Result<(), LocalProtectionError> {
    let prefix =
        random::length_prefix(associated_data).map_err(|_| LocalProtectionError::Internal)?;
    random::hedged(
        random::WRAP_NONCE_DOMAIN,
        hedge_key.expose(),
        root_key.read(RootKeyUse::Seal(SealUse(()))),
        &[&prefix, associated_data],
        nonce,
    );
    Ok(())
}

/// The AAD of a device key: purpose string, the format `version` of the record,
/// then the registration id, big endian.
pub(super) fn device_key_aad(
    version: u8,
    registration_id: RegistrationId,
) -> [u8; DEVICE_KEY_AAD_LEN] {
    let mut aad = [0_u8; DEVICE_KEY_AAD_LEN];
    aad[..DEVICE_KEY_AAD.len()].copy_from_slice(DEVICE_KEY_AAD);
    aad[DEVICE_KEY_AAD.len()] = version;
    aad[DEVICE_KEY_AAD.len() + 1..].copy_from_slice(&registration_id.get().to_be_bytes());
    aad
}

/// Seals a device key at the format version of the writer.
///
/// # Errors
///
/// [`LocalProtectionError::Internal`] (unreachable in practice).
pub(super) fn seal_device_key(
    root_key: &RootKey,
    key: &DeviceAuthKey,
    registration_id: RegistrationId,
    nonce: &[u8; NONCE_LEN],
) -> Result<[u8; SEALED_LEN], LocalProtectionError> {
    seal_device_key_at(
        root_key,
        key,
        registration_id,
        device_key_wrap::FORMAT_VERSION,
        nonce,
    )
}

fn seal_device_key_at(
    root_key: &RootKey,
    key: &DeviceAuthKey,
    registration_id: RegistrationId,
    version: u8,
    nonce: &[u8; NONCE_LEN],
) -> Result<[u8; SEALED_LEN], LocalProtectionError> {
    seal_block(
        root_key.read(RootKeyUse::Seal(SealUse(()))),
        nonce,
        &device_key_aad(version, registration_id),
        key.expose(),
    )
}

/// Opens a device key into the zeroizing block `out` of `device_auth.rs`, the
/// file that owns it: no writable block leaves that file (card PS-750,
/// security-lead finding R1 on PS-743). The [`SealedKeyOpening`] permission only
/// that file can make. On an error `out` holds unauthenticated bytes and the
/// caller drops (and so wipes) its block without using it.
///
/// # Errors
///
/// [`LocalProtectionError::WrongPasswordOrFactor`] when the tag does not verify.
pub(crate) fn open_device_key_into(
    _permission: SealedKeyOpening,
    root_key: &RootKey,
    wrapped: &WrappedDeviceAuthKey,
    registration_id: RegistrationId,
    out: &mut [u8; ROOT_KEY_LEN],
) -> Result<(), LocalProtectionError> {
    open_block_into(
        root_key.read(RootKeyUse::Seal(SealUse(()))),
        &wrapped.nonce(),
        &device_key_aad(wrapped.version(), registration_id),
        &wrapped.sealed(),
        out,
    )
}

/// The AAD of a database key: purpose string, then the format `version` of the
/// record.
pub(super) fn database_key_aad(version: u8) -> [u8; DATABASE_KEY_AAD_LEN] {
    let mut aad = [0_u8; DATABASE_KEY_AAD_LEN];
    aad[..DATABASE_KEY_AAD.len()].copy_from_slice(DATABASE_KEY_AAD);
    aad[DATABASE_KEY_AAD.len()] = version;
    aad
}

/// Seals a database key at the format version of the writer.
///
/// # Errors
///
/// [`LocalProtectionError::Internal`] (unreachable in practice).
pub(super) fn seal_database_key(
    root_key: &RootKey,
    key: &DatabaseKey,
    nonce: &[u8; NONCE_LEN],
) -> Result<[u8; SEALED_LEN], LocalProtectionError> {
    seal_database_key_at(root_key, key, database_key::FORMAT_VERSION, nonce)
}

fn seal_database_key_at(
    root_key: &RootKey,
    key: &DatabaseKey,
    version: u8,
    nonce: &[u8; NONCE_LEN],
) -> Result<[u8; SEALED_LEN], LocalProtectionError> {
    seal_block(
        root_key.read(RootKeyUse::Seal(SealUse(()))),
        nonce,
        &database_key_aad(version),
        key.read(DatabaseKeyRead(())),
    )
}

/// Opens a database key into the zeroizing block `out` of `database_key.rs`, the
/// file that owns it; the [`DatabaseKeyOpening`] permission only that file can
/// make. On an error `out` holds unauthenticated bytes and the caller drops (and
/// so wipes) its block without using it.
///
/// # Errors
///
/// [`LocalProtectionError::WrongPasswordOrFactor`] when the tag does not verify.
pub(super) fn open_database_key_into(
    _permission: DatabaseKeyOpening,
    root_key: &RootKey,
    wrapped: &WrappedDatabaseKey,
    out: &mut [u8; ROOT_KEY_LEN],
) -> Result<(), LocalProtectionError> {
    open_block_into(
        root_key.read(RootKeyUse::Seal(SealUse(()))),
        &wrapped.nonce(),
        &database_key_aad(wrapped.version()),
        &wrapped.sealed(),
        out,
    )
}

/// AES-256-GCM of one 32-byte secret block. Private: every use above builds its
/// label and AAD.
fn seal_block(
    key: &[u8; WRAP_KEY_LEN],
    nonce: &[u8; NONCE_LEN],
    aad: &[u8],
    plaintext: &[u8; ROOT_KEY_LEN],
) -> Result<[u8; SEALED_LEN], LocalProtectionError> {
    let mut sealed = [0_u8; SEALED_LEN];
    let (body, tag) = sealed.split_at_mut(ROOT_KEY_LEN);
    body.copy_from_slice(plaintext);
    tag.copy_from_slice(&encrypt_in_place(key, nonce, aad, body)?);
    Ok(sealed)
}

/// Decrypts `sealed` into the caller's zeroizing block `out` and verifies the
/// tag. On an error `out` holds unauthenticated bytes: the caller drops (and
/// so wipes) its block without using it. Private, like [`seal_block`].
fn open_block_into(
    key: &[u8; WRAP_KEY_LEN],
    nonce: &[u8; NONCE_LEN],
    aad: &[u8],
    sealed: &[u8; SEALED_LEN],
    out: &mut [u8; ROOT_KEY_LEN],
) -> Result<(), LocalProtectionError> {
    let (body, tag) = sealed.split_at(ROOT_KEY_LEN);
    out.copy_from_slice(body);
    decrypt_in_place(key, nonce, aad, out, tag)
}

/// Encrypts `body` in place and returns the tag: libsignal's AES-256-GCM.
#[expect(
    clippy::disallowed_types,
    reason = "PS-863: this file is the only AES-256-GCM under the root key and a wrap key"
)]
fn encrypt_in_place(
    key: &[u8; WRAP_KEY_LEN],
    nonce: &[u8],
    aad: &[u8],
    body: &mut [u8],
) -> Result<[u8; TAG_LEN], LocalProtectionError> {
    let mut encryption = signal_crypto::Aes256GcmEncryption::new(key, nonce, aad)
        .map_err(|_| LocalProtectionError::Internal)?;
    encryption.encrypt(body);
    Ok(encryption.compute_tag())
}

/// Decrypts `body` in place and verifies `tag`: libsignal's AES-256-GCM.
#[expect(
    clippy::disallowed_types,
    reason = "PS-863: this file is the only AES-256-GCM under the root key and a wrap key"
)]
fn decrypt_in_place(
    key: &[u8; WRAP_KEY_LEN],
    nonce: &[u8],
    aad: &[u8],
    body: &mut [u8],
    tag: &[u8],
) -> Result<(), LocalProtectionError> {
    let mut decryption = signal_crypto::Aes256GcmDecryption::new(key, nonce, aad)
        .map_err(|_| LocalProtectionError::Internal)?;
    decryption.decrypt(body);
    decryption
        .verify_tag(tag)
        .map_err(|_| LocalProtectionError::WrongPasswordOrFactor)
}

#[cfg(test)]
mod tests;
