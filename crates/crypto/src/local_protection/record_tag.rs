// SPDX-License-Identifier: AGPL-3.0-only
//! The record tags and the keyed record-set sum of the client store (ADR 0002
//! section 2.12).
//!
//! ```text
//! PRK = HKDF-SHA256-Extract(salt = none, IKM = database key)
//! Kt  = HKDF-Expand(PRK, "pigeon.store.record-tag.v1", 32)
//! Ks  = HKDF-Expand(PRK, "pigeon.store.record-set.v1", 32)
//! T   = HMAC-SHA256(Kt, u32 BE len(name) || name || u64 BE seq || value)   32 bytes
//! e   = HMAC-SHA256(Ks, T)                                                 32 bytes
//! S   = sum of e over every record, each e a 256-bit little-endian integer, mod 2^256
//! ```
//!
//! `SQLCipher` authenticates each page on its own (ciphertext, IV, page number),
//! so a page of an older copy of the file, put back at its own place, still
//! passes. The tag `T` binds a record's name, its write sequence number and its
//! whole value, so a value whose local part and overflow tail come from two
//! records does not verify. The sum `S` binds the whole set of records: the
//! store keeps it in one head row and checks it at every open, so a file in
//! which only some pages were put back fails the open. `S` is additive and not
//! XOR: with XOR an element seen twice cancels out, with a sum it does not.
//!
//! The keys are derived in `database_key.rs` ([`DatabaseKey::record_keys`]),
//! the only reader of the database key bytes besides `seal.rs`. [`RecordKeys`]
//! is a secret type: zeroized on drop, no `Debug`, `Display`, `Clone`, `Copy`,
//! `Default`, `Serialize` or bytes getter (compile-fail tests in
//! `tests/ui/fail/record_keys_*.rs`). [`RecordTag`] and [`RecordSetSum`] are
//! MACs stored inside `SQLCipher`; neither derives `PartialEq` or `Debug`, and
//! the sum is compared in constant time ([`RecordSetSum::ct_eq`]). The element
//! `e` never leaves this module.
//!
//! [`DatabaseKey::record_keys`]: super::database_key::DatabaseKey::record_keys

use hmac::digest::consts::U32;
use hmac::{KeyInit as _, Mac};
use sha2::Sha256;
use subtle::ConstantTimeEq as _;
use zeroize::ZeroizeOnDrop;

use crate::error::LocalProtectionError;
use crate::secret::Secret;

/// The HKDF info of the record tag key `Kt` (ADR 0002 section 2.12).
pub(super) const RECORD_TAG_INFO: &[u8] = b"pigeon.store.record-tag.v1";
/// The HKDF info of the record-set key `Ks` (ADR 0002 section 2.12).
pub(super) const RECORD_SET_INFO: &[u8] = b"pigeon.store.record-set.v1";

/// Length of `Kt` and of `Ks`.
const KEY_LEN: usize = 32;
/// Length of a tag, of an element and of the sum: one HMAC-SHA256 output.
const MAC_LEN: usize = 32;
/// Bytes of one limb of the 256-bit sum.
const LIMB_LEN: usize = 8;

/// The two keys of the record layer of one database: the tag key `Kt` and the
/// record-set key `Ks`. A secret type (see the module docs).
pub struct RecordKeys {
    tag_key: Secret<[u8; KEY_LEN]>,
    set_key: Secret<[u8; KEY_LEN]>,
}

impl ZeroizeOnDrop for RecordKeys {}

/// The tag `T` of one stored record. Not secret (a MAC), but kept inside the
/// encrypted database; exact length.
pub struct RecordTag([u8; MAC_LEN]);

/// The keyed sum `S` over every record of a database. Kept in the head row of
/// the store; exact length.
pub struct RecordSetSum([u8; MAC_LEN]);

impl RecordKeys {
    /// Two zeroed keys, filled in place by the derivation in `database_key.rs`.
    pub(super) fn zeroed() -> Self {
        Self {
            tag_key: Secret::zeroed(),
            set_key: Secret::zeroed(),
        }
    }

    /// Write access to `(Kt, Ks)`, for the derivation alone.
    pub(super) fn fill_in_place(&mut self) -> (&mut [u8; KEY_LEN], &mut [u8; KEY_LEN]) {
        (self.tag_key.fill_in_place(), self.set_key.fill_in_place())
    }

    /// The tag of the record `name` written with sequence number `sequence`
    /// and value `value`.
    ///
    /// # Errors
    ///
    /// [`LocalProtectionError::RecordTagMismatch`] when `name` is longer than
    /// its 4-byte length prefix can say (no stored name is), and
    /// [`LocalProtectionError::Internal`] (unreachable: HMAC takes any key).
    pub fn tag(
        &self,
        name: &str,
        sequence: u64,
        value: &[u8],
    ) -> Result<RecordTag, LocalProtectionError> {
        let mac = tag_mac(self.tag_key.expose(), name, sequence, value)?;
        Ok(RecordTag(mac.finalize().into_bytes().into()))
    }

    /// Checks `tag` against the record `name`, `sequence`, `value`, in
    /// constant time.
    ///
    /// # Errors
    ///
    /// [`LocalProtectionError::RecordTagMismatch`] when the tag does not
    /// verify, and [`LocalProtectionError::Internal`] (unreachable).
    pub fn verify(
        &self,
        name: &str,
        sequence: u64,
        value: &[u8],
        tag: &RecordTag,
    ) -> Result<(), LocalProtectionError> {
        tag_mac(self.tag_key.expose(), name, sequence, value)?
            .verify_slice(&tag.0)
            .map_err(|_| LocalProtectionError::RecordTagMismatch)
    }

    /// Adds the element of `tag` to `sum`.
    ///
    /// # Errors
    ///
    /// [`LocalProtectionError::Internal`] (unreachable: HMAC takes any key).
    pub fn add(&self, sum: &mut RecordSetSum, tag: &RecordTag) -> Result<(), LocalProtectionError> {
        let element = self.element(tag)?;
        add_with_carry(&mut sum.0, &element, false);
        Ok(())
    }

    /// Removes the element of `tag` from `sum`: adds its two's complement,
    /// `!e + 1`, so `remove` undoes `add` for every sum.
    ///
    /// # Errors
    ///
    /// [`LocalProtectionError::Internal`] (unreachable: HMAC takes any key).
    pub fn remove(
        &self,
        sum: &mut RecordSetSum,
        tag: &RecordTag,
    ) -> Result<(), LocalProtectionError> {
        let element = self.element(tag)?.map(|byte| !byte);
        add_with_carry(&mut sum.0, &element, true);
        Ok(())
    }

    /// `e = HMAC-SHA256(Ks, T)`.
    fn element(&self, tag: &RecordTag) -> Result<[u8; MAC_LEN], LocalProtectionError> {
        let mut mac = keyed_mac(self.set_key.expose())?;
        mac.update(&tag.0);
        Ok(mac.finalize().into_bytes().into())
    }
}

impl RecordTag {
    /// The exact length of a stored tag.
    pub const LEN: usize = MAC_LEN;

    /// Reads a stored tag of exactly [`RecordTag::LEN`] bytes.
    ///
    /// # Errors
    ///
    /// [`LocalProtectionError::RecordTagMismatch`] for any other length.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, LocalProtectionError> {
        bytes
            .try_into()
            .map(Self)
            .map_err(|_| LocalProtectionError::RecordTagMismatch)
    }

    /// The bytes to store.
    #[must_use]
    pub const fn to_bytes(&self) -> [u8; Self::LEN] {
        self.0
    }
}

impl RecordSetSum {
    /// The exact length of a stored sum.
    pub const LEN: usize = MAC_LEN;

    /// The sum of the empty set: zero.
    pub const EMPTY: Self = Self([0; MAC_LEN]);

    /// Reads a stored sum of exactly [`RecordSetSum::LEN`] bytes.
    ///
    /// # Errors
    ///
    /// [`LocalProtectionError::RecordTagMismatch`] for any other length.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, LocalProtectionError> {
        bytes
            .try_into()
            .map(Self)
            .map_err(|_| LocalProtectionError::RecordTagMismatch)
    }

    /// The bytes to store.
    #[must_use]
    pub const fn to_bytes(&self) -> [u8; Self::LEN] {
        self.0
    }

    /// `true` when both sums are equal, compared in constant time.
    #[must_use]
    pub fn ct_eq(&self, other: &Self) -> bool {
        self.0.ct_eq(&other.0).into()
    }
}

/// The MAC state of a tag over `u32 BE len(name) || name || u64 BE sequence ||
/// value`, before its output: the tag and its check finish it.
fn tag_mac(
    key: &[u8; KEY_LEN],
    name: &str,
    sequence: u64,
    value: &[u8],
) -> Result<impl Mac<OutputSize = U32>, LocalProtectionError> {
    let name_len =
        u32::try_from(name.len()).map_err(|_| LocalProtectionError::RecordTagMismatch)?;
    let mut mac = keyed_mac(key)?;
    mac.update(&name_len.to_be_bytes());
    mac.update(name.as_bytes());
    mac.update(&sequence.to_be_bytes());
    mac.update(value);
    Ok(mac)
}

/// HMAC-SHA256 under `key`: the one MAC of this module.
#[expect(
    clippy::disallowed_types,
    reason = "the record tag and the record-set element of ADR 0002 section 2.12 are HMAC-SHA256 under the record keys derived in database_key.rs"
)]
fn keyed_mac(key: &[u8; KEY_LEN]) -> Result<impl Mac<OutputSize = U32>, LocalProtectionError> {
    hmac::Hmac::<Sha256>::new_from_slice(key).map_err(|_| LocalProtectionError::Internal)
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

#[cfg(test)]
mod tests;
