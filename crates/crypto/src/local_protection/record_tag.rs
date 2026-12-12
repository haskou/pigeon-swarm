// SPDX-License-Identifier: AGPL-3.0-only
//! The record tags and the keyed record-set sum of the client store (ADR 0002
//! section 2.12): `T = HMAC-SHA256(Kt, u32 BE len(name) || name || u64 BE seq
//! || value)`, `e = HMAC-SHA256(Ks, T)`, and `S` the sum of every `e` mod
//! 2^256, with `Kt` and `Ks` expanded from the database key.
//!
//! `SQLCipher` authenticates each page on its own, so an older page put back at
//! its place still passes: `T` binds a record's name, write sequence number and
//! whole value, and `S`, kept in one head row and checked at every open, binds
//! the whole set. `S` is additive, not XOR, so an element seen twice does not
//! cancel out. The keys come from `DatabaseKey::record_keys`
//! (`database_key.rs`) and the MACs run in the `local_protection` module of
//! `pigeon-crypto-primitives`, where the element `e` stays. [`RecordKeys`] is a secret
//! type (compile-fail tests `tests/ui/fail/record_keys_*.rs`); [`RecordTag`]
//! and [`RecordSetSum`] derive no `PartialEq` or `Debug`, and the sum compares
//! in constant time ([`RecordSetSum::ct_eq`]). Notes: ADR 0002 section 2.12.2,
//! `local_protection/record_tag.rs`.

use pigeon_crypto_primitives::local_protection::{self as primitive, RecordError};
use subtle::ConstantTimeEq as _;
use zeroize::ZeroizeOnDrop;

use crate::error::LocalProtectionError;

/// Length of a tag, of an element and of the sum: one HMAC-SHA256 output.
const MAC_LEN: usize = 32;

/// The two keys of the record layer of one database: the tag key `Kt` and the
/// record-set key `Ks`, held by the primitive layer. A secret type (see the
/// module docs).
pub struct RecordKeys(primitive::RecordKeys);

impl ZeroizeOnDrop for RecordKeys {}

/// The tag `T` of one stored record. Not secret (a MAC), but kept inside the
/// encrypted database; exact length.
pub struct RecordTag([u8; MAC_LEN]);

/// The keyed sum `S` over every record of a database. Kept in the head row of
/// the store; exact length.
pub struct RecordSetSum([u8; MAC_LEN]);

impl RecordKeys {
    /// The keys of the primitive layer, as the record layer of one database.
    pub(super) const fn new(keys: primitive::RecordKeys) -> Self {
        Self(keys)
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
        self.0
            .tag(name, sequence, value)
            .map(RecordTag)
            .map_err(record_error)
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
        self.0
            .verify(name, sequence, value, &tag.0)
            .map_err(record_error)
    }

    /// Adds the element of `tag` to `sum`.
    ///
    /// # Errors
    ///
    /// [`LocalProtectionError::Internal`] (unreachable: HMAC takes any key).
    pub fn add(&self, sum: &mut RecordSetSum, tag: &RecordTag) -> Result<(), LocalProtectionError> {
        self.0.add(&mut sum.0, &tag.0).map_err(record_error)
    }

    /// Removes the element of `tag` from `sum`, so `remove` undoes `add` for
    /// every sum.
    ///
    /// # Errors
    ///
    /// [`LocalProtectionError::Internal`] (unreachable: HMAC takes any key).
    pub fn remove(
        &self,
        sum: &mut RecordSetSum,
        tag: &RecordTag,
    ) -> Result<(), LocalProtectionError> {
        self.0.remove(&mut sum.0, &tag.0).map_err(record_error)
    }
}

/// The error of the primitive layer in the error of this crate: a tag that
/// does not verify and a name too long to be tagged are both a mismatch.
const fn record_error(error: RecordError) -> LocalProtectionError {
    match error {
        RecordError::Mismatch | RecordError::NameTooLong => LocalProtectionError::RecordTagMismatch,
        RecordError::Internal => LocalProtectionError::Internal,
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

#[cfg(test)]
mod tests;
