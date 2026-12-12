// SPDX-License-Identifier: AGPL-3.0-only
//! The record keys of the client store (ADR 0002 section 2.12): `Kt` and `Ks`
//! are expanded from the 32 database key bytes, the tag is `T =
//! HMAC-SHA256(Kt, u32 BE len(name) || name || u64 BE seq || value)`, the
//! element is `e = HMAC-SHA256(Ks, T)` and the record-set sum `S` is the sum of
//! every `e` mod 2^256.
//!
//! `SQLCipher` authenticates each page on its own, so an older page put back at
//! its place still passes: `T` binds a record's name, write sequence number and
//! whole value, and `S`, kept in one head row and checked at every open, binds
//! the whole set. `S` is additive, not XOR, so an element seen twice does not
//! cancel out. The two labels are private and the keys have no byte exit: a
//! caller makes and checks tags and folds them into a sum, and the element `e`
//! never leaves this module.
//!
//! The root key of the profile ([`RootKey`], ADR 0013 rows 3 and 6, ADR 0001
//! section 2.5) lives here too: drawn, opened, sealed and hedged inside this
//! crate, so the AES-256-GCM key of a root key is made in one place and no byte
//! of a root key leaves it.

use core::fmt;

use hmac::digest::consts::U32;
use hmac::{KeyInit as _, Mac};
use pigeon_crypto_base::secret::Secret;
use pigeon_keys::aead::{self, WrapKey};
use pigeon_keys::error::KeysError;
use sha2::Sha256;
use subtle::ConstantTimeEq as _;
use zeroize::ZeroizeOnDrop;

use crate::random::fill;
use crate::random::hedge::{HedgeDomain, HedgeKey, ShapeError, hedged, hedged_root_key};

/// The HKDF info of the record tag key `Kt` (ADR 0002 section 2.12).
const RECORD_TAG_INFO: &[u8] = b"pigeon.store.record-tag.v1";
/// The HKDF info of the record-set key `Ks` (ADR 0002 section 2.12).
const RECORD_SET_INFO: &[u8] = b"pigeon.store.record-set.v1";

/// Length of the database key, of `Kt` and of `Ks`.
const KEY_LEN: usize = 32;
/// Length of a tag, of an element and of the sum: one HMAC-SHA256 output.
const MAC_LEN: usize = 32;
/// Bytes of one limb of the 256-bit sum.
const LIMB_LEN: usize = 8;
/// Length of a root key and of the AES-256-GCM key made of it.
const ROOT_KEY_LEN: usize = 32;
/// Length of the 64 canonical seed bytes, the `S` of the root-key row.
const SEED_LEN: usize = 64;
/// Length of the process context: `u64` BE start time ‖ `u64` BE counter.
const PROCESS_CONTEXT_LEN: usize = 16;
/// Length of an AES-256-GCM nonce.
const NONCE_LEN: usize = 12;
/// Length of an AES-256-GCM tag.
const TAG_LEN: usize = 16;
/// Length of a sealed root key: the 32 ciphertext bytes and the tag.
const SEALED_LEN: usize = ROOT_KEY_LEN + TAG_LEN;

/// The two keys of the record layer of one database: the tag key `Kt` and the
/// record-set key `Ks`, in locked blocks. A secret type: no `Debug`, `Display`,
/// `Clone`, `Serialize`, `PartialEq` or byte exit.
pub struct RecordKeys {
    tag_key: Secret<[u8; KEY_LEN]>,
    set_key: Secret<[u8; KEY_LEN]>,
}

impl ZeroizeOnDrop for RecordKeys {}

/// Why a record operation failed. Carries no byte of a key, a name or a value.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RecordError {
    /// The tag does not verify for the record.
    Mismatch,
    /// The name is longer than its 4-byte length prefix can say (no stored name
    /// is).
    NameTooLong,
    /// An internal step failed (unreachable in practice: HKDF takes 32 bytes
    /// and HMAC takes any key).
    Internal,
}

impl fmt::Display for RecordError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::Mismatch => "the record tag does not verify",
            Self::NameTooLong => "the record name is too long to be tagged",
            Self::Internal => "an internal record key step failed",
        })
    }
}

impl std::error::Error for RecordError {}

/// The two keys of the record layer of the store (ADR 0002 section 2.12): one
/// HKDF-SHA256 extract of the database key with no salt, then two expands,
/// `pigeon.store.record-tag.v1` for the tag key and `pigeon.store.record-set.v1`
/// for the record-set key, 32 bytes each, written in place. The database key
/// itself stays `SQLCipher`'s raw key; the two labels keep the derived keys
/// apart from it and from each other.
///
/// # Errors
///
/// [`RecordError::Internal`] never in practice (32 bytes is a valid HKDF
/// length); typed so that nothing panics.
pub fn record_keys(database_key: &[u8; KEY_LEN]) -> Result<RecordKeys, RecordError> {
    let derivation = hkdf::Hkdf::<Sha256>::new(None, database_key);
    let mut keys = RecordKeys {
        tag_key: Secret::zeroed(),
        set_key: Secret::zeroed(),
    };
    derivation
        .expand(RECORD_TAG_INFO, keys.tag_key.fill_in_place())
        .and_then(|()| derivation.expand(RECORD_SET_INFO, keys.set_key.fill_in_place()))
        .map_err(|_| RecordError::Internal)?;
    Ok(keys)
}

impl RecordKeys {
    /// The tag of the record `name` written with sequence number `sequence`
    /// and value `value`.
    ///
    /// # Errors
    ///
    /// [`RecordError::NameTooLong`] when `name` is longer than its 4-byte
    /// length prefix can say, and [`RecordError::Internal`] (unreachable).
    pub fn tag(
        &self,
        name: &str,
        sequence: u64,
        value: &[u8],
    ) -> Result<[u8; MAC_LEN], RecordError> {
        Ok(tag_mac(self.tag_key.expose(), name, sequence, value)?
            .finalize()
            .into_bytes()
            .into())
    }

    /// Checks `tag` against the record `name`, `sequence`, `value`, in
    /// constant time.
    ///
    /// # Errors
    ///
    /// [`RecordError::Mismatch`] when the tag does not verify,
    /// [`RecordError::NameTooLong`] as for [`RecordKeys::tag`], and
    /// [`RecordError::Internal`] (unreachable).
    pub fn verify(
        &self,
        name: &str,
        sequence: u64,
        value: &[u8],
        tag: &[u8; MAC_LEN],
    ) -> Result<(), RecordError> {
        tag_mac(self.tag_key.expose(), name, sequence, value)?
            .verify_slice(tag)
            .map_err(|_| RecordError::Mismatch)
    }

    /// Adds the element of `tag` to `sum`.
    ///
    /// # Errors
    ///
    /// [`RecordError::Internal`] (unreachable: HMAC takes any key).
    pub fn add(&self, sum: &mut [u8; MAC_LEN], tag: &[u8; MAC_LEN]) -> Result<(), RecordError> {
        let element = self.element(tag)?;
        add_with_carry(sum, &element, false);
        Ok(())
    }

    /// Removes the element of `tag` from `sum`: adds its two's complement,
    /// `!e + 1`, so `remove` undoes `add` for every sum.
    ///
    /// # Errors
    ///
    /// [`RecordError::Internal`] (unreachable: HMAC takes any key).
    pub fn remove(&self, sum: &mut [u8; MAC_LEN], tag: &[u8; MAC_LEN]) -> Result<(), RecordError> {
        let element = self.element(tag)?.map(|byte| !byte);
        add_with_carry(sum, &element, true);
        Ok(())
    }

    /// `e = HMAC-SHA256(Ks, T)`.
    fn element(&self, tag: &[u8; MAC_LEN]) -> Result<[u8; MAC_LEN], RecordError> {
        let mut mac = keyed_mac(self.set_key.expose())?;
        mac.update(tag);
        Ok(mac.finalize().into_bytes().into())
    }
}

/// The MAC state of a tag over `u32 BE len(name) || name || u64 BE sequence ||
/// value`, before its output: the tag and its check finish it.
fn tag_mac(
    key: &[u8; KEY_LEN],
    name: &str,
    sequence: u64,
    value: &[u8],
) -> Result<impl Mac<OutputSize = U32>, RecordError> {
    let name_len = u32::try_from(name.len()).map_err(|_| RecordError::NameTooLong)?;
    let mut mac = keyed_mac(key)?;
    mac.update(&name_len.to_be_bytes());
    mac.update(name.as_bytes());
    mac.update(&sequence.to_be_bytes());
    mac.update(value);
    Ok(mac)
}

/// HMAC-SHA256 under `key`: the one MAC of this module.
fn keyed_mac(key: &[u8; KEY_LEN]) -> Result<impl Mac<OutputSize = U32>, RecordError> {
    hmac::Hmac::<Sha256>::new_from_slice(key).map_err(|_| RecordError::Internal)
}

/// `sum := sum + addend + carry` mod 2^256, both little-endian, in four
/// 64-bit limbs. `carry` is the incoming carry: `true` with a bitwise
/// complement as `addend` subtracts.
fn add_with_carry(sum: &mut [u8; MAC_LEN], addend: &[u8; MAC_LEN], carry: bool) {
    let mut carry = carry;
    let (sum_limbs, _) = sum.as_chunks_mut::<LIMB_LEN>();
    let (addend_limbs, _) = addend.as_chunks::<LIMB_LEN>();
    for (limb, addend) in sum_limbs.iter_mut().zip(addend_limbs) {
        let (partial, first) =
            u64::from_le_bytes(*limb).overflowing_add(u64::from_le_bytes(*addend));
        let (total, second) = partial.overflowing_add(u64::from(carry));
        *limb = total.to_le_bytes();
        // At most one of the two adds wraps: after a wrap of the first,
        // `partial` is at most 2^64 - 2, so adding the carry cannot wrap too.
        carry = first || second;
    }
}

/// Why a root key could not be sealed or opened. Carries no byte of a key.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RootKeyError {
    /// The tag does not verify: a wrong key, or an edited nonce, AAD or
    /// ciphertext.
    TagMismatch,
    /// An internal step failed (unreachable in practice: the key and nonce
    /// sizes are fixed here).
    Internal,
}

impl fmt::Display for RootKeyError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::TagMismatch => "the root key does not authenticate",
            Self::Internal => "an internal root key step failed",
        })
    }
}

impl std::error::Error for RootKeyError {}

/// The root key of a profile (ADR 0001 section 2.5, ADR 0013 rows 3 and 6): 32
/// bytes in a locked block. A secret type: zeroized on drop, no `Debug`,
/// `Display`, `Clone`, `PartialEq`, `Serialize` or byte exit, and no constructor
/// from chosen bytes outside the `test-support` feature. It is drawn
/// ([`RootKey::generate`], [`RootKey::generate_hedged`]), opened and sealed
/// under a wrap key, and the only values made of it are its AES-256-GCM key, the
/// nonce of its own wrap and the hedge key `HK` ([`HedgeKey::derive`]).
pub struct RootKey(Secret<[u8; ROOT_KEY_LEN]>);

impl ZeroizeOnDrop for RootKey {}

impl RootKey {
    /// A new root key from the aborting operating-system draw (ADR 0013 section
    /// 3.4: no secret exists yet to hedge it with).
    #[must_use]
    pub fn generate() -> Self {
        let mut root_key = Self(Secret::zeroed());
        fill(root_key.0.fill_in_place());
        root_key
    }

    /// A new root key hedged with the seed in memory (ADR 0013 row 3, label
    /// `pigeon.random.root-key.v1`): `S` is the 64 canonical seed bytes, there
    /// is no `X`, and `context` is the 16 bytes of the process context (start
    /// time ‖ root-key counter), so the same seed gives another key at every
    /// draw even when the generator repeats `R`.
    #[must_use]
    pub fn generate_hedged(seed: &[u8; SEED_LEN], context: &[u8; PROCESS_CONTEXT_LEN]) -> Self {
        let mut root_key = Self(Secret::zeroed());
        hedged_root_key(seed, context, root_key.0.fill_in_place());
        root_key
    }

    /// Opens a sealed root key: decrypts into the block of the new key and
    /// verifies the tag before the key is returned.
    ///
    /// # Errors
    ///
    /// [`RootKeyError::TagMismatch`] when the tag does not verify (the block is
    /// wiped), [`RootKeyError::Internal`] (unreachable in practice).
    pub fn open(
        wrap_key: &WrapKey,
        nonce: &[u8; NONCE_LEN],
        aad: &[u8],
        sealed: &[u8; SEALED_LEN],
    ) -> Result<Self, RootKeyError> {
        let (body, tag) = sealed.split_at(ROOT_KEY_LEN);
        let tag = <&[u8; TAG_LEN]>::try_from(tag).map_err(|_| RootKeyError::Internal)?;
        let mut root_key = Self(Secret::zeroed());
        let block = root_key.0.fill_in_place();
        block.copy_from_slice(body);
        aead::open_wrap(wrap_key, nonce, aad, block, tag).map_err(|error| match error {
            KeysError::DecryptionFailed => RootKeyError::TagMismatch,
            _ => RootKeyError::Internal,
        })?;
        Ok(root_key)
    }

    /// Seals this root key under `wrap_key`, binding `nonce` and `aad`.
    ///
    /// # Errors
    ///
    /// [`RootKeyError::Internal`] (unreachable in practice).
    pub fn seal(
        &self,
        wrap_key: &WrapKey,
        nonce: &[u8; NONCE_LEN],
        aad: &[u8],
    ) -> Result<[u8; SEALED_LEN], RootKeyError> {
        let mut sealed = [0_u8; SEALED_LEN];
        let (body, tag) = sealed.split_at_mut(ROOT_KEY_LEN);
        body.copy_from_slice(self.0.expose());
        let made =
            aead::seal_wrap(wrap_key, nonce, aad, body).map_err(|_| RootKeyError::Internal)?;
        tag.copy_from_slice(&made);
        Ok(sealed)
    }

    /// The AES-256-GCM key of this root key, in a block of its own, for the
    /// sealers of the records that the root key protects.
    #[must_use]
    pub fn aead_key(&self) -> WrapKey {
        let mut secret = Secret::<[u8; ROOT_KEY_LEN]>::zeroed();
        secret.fill_in_place().copy_from_slice(self.0.expose());
        WrapKey::new(secret)
    }

    /// The nonce of the wrap of this root key (ADR 0013 row 6): `S` = the hedge
    /// key, `X` = this root key, context `u16 BE len(AAD) ‖ AAD`, from a fresh
    /// `R`.
    ///
    /// # Errors
    ///
    /// [`ShapeError`] when `aad` is longer than its prefix can say.
    pub fn wrap_nonce(
        &self,
        hedge_key: &HedgeKey,
        aad: &[u8],
    ) -> Result<[u8; NONCE_LEN], ShapeError> {
        let mut nonce = [0_u8; NONCE_LEN];
        hedged(
            HedgeDomain::WrapNonce,
            hedge_key,
            self.0.expose(),
            &[aad],
            &mut nonce,
        )?;
        Ok(nonce)
    }

    /// Constant-time equality (the write check of a wrap).
    #[must_use]
    pub fn same_as(&self, other: &Self) -> bool {
        self.0.expose().ct_eq(other.0.expose()).into()
    }

    /// The bytes, for the derivation of the hedge key in this crate only.
    pub(crate) fn hedge_input(&self) -> &[u8; ROOT_KEY_LEN] {
        self.0.expose()
    }

    /// A root key of the given bytes, for the tests of the callers.
    #[cfg(feature = "test-support")]
    #[must_use]
    #[inline(never)]
    pub fn from_test_bytes(bytes: [u8; ROOT_KEY_LEN]) -> Self {
        let mut root_key = Self(Secret::zeroed());
        root_key.0.fill_in_place().copy_from_slice(&bytes);
        root_key
    }

    /// The bytes, for the vectors of the tests.
    #[cfg(feature = "test-support")]
    #[must_use]
    #[inline(never)]
    pub fn test_bytes(&self) -> &[u8; ROOT_KEY_LEN] {
        self.0.expose()
    }
}

#[cfg(test)]
mod root_key_tests;
#[cfg(test)]
mod tests;
