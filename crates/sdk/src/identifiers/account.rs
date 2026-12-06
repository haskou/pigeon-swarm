// SPDX-License-Identifier: AGPL-3.0-only
//! The keys and the id of an account (spec sections 3.2 and 3.13.7).
//!
//! The id is computed from both identity keys and has no other source, so one
//! account has one id; the pair of keys that a verified record gave comes only
//! from the record.

use std::fmt;

use pigeon_crypto::{
    account::{AccountId as CryptoAccountId, IdentityPqKeyHash},
    identity::IdentityPublicKey as CryptoIdentityPublicKey,
    identity_pq::IdentityPqPublicKey as CryptoIdentityPqPublicKey,
    identity_records::AccountKeys as CryptoAccountKeys,
};

use crate::error::{CryptoCause, IdentityKeyCause};

/// The serialized length of an identity public key.
pub const IDENTITY_KEY_BYTES: usize = 33;

/// The serialized length of the ML-DSA-87 identity public key.
pub const IDENTITY_PQ_KEY_BYTES: usize = 2592;

/// The length of an account id.
pub const ACCOUNT_ID_BYTES: usize = 32;

/// The classical identity public key of an account. Public data.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct IdentityPublicKey(CryptoIdentityPublicKey);

impl IdentityPublicKey {
    /// The key of its 33 serialized bytes.
    ///
    /// # Errors
    /// [`IdentityKeyCause`] unless `bytes` are the canonical encoding of a key.
    pub fn from_serialized(bytes: &[u8]) -> Result<Self, IdentityKeyCause> {
        CryptoIdentityPublicKey::from_serialized(bytes)
            .map(Self)
            .map_err(IdentityKeyCause)
    }

    /// The 33 serialized bytes of the key.
    #[must_use]
    pub fn serialize(&self) -> [u8; IDENTITY_KEY_BYTES] {
        self.0.serialize()
    }

    /// The key as this crate holds it.
    #[cfg(test)]
    pub(crate) const fn from_crypto(key: CryptoIdentityPublicKey) -> Self {
        Self(key)
    }

    /// The key as the lower crates hold it, borrowed.
    pub(crate) const fn as_crypto(&self) -> &CryptoIdentityPublicKey {
        &self.0
    }
}

impl fmt::Debug for IdentityPublicKey {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Debug::fmt(&self.0, formatter)
    }
}

/// The ML-DSA-87 identity public key of an account, 2 592 bytes: the key a
/// contact pins. Public data.
#[derive(Clone, PartialEq, Eq)]
pub struct IdentityPqPublicKey(CryptoIdentityPqPublicKey);

impl IdentityPqPublicKey {
    /// The key of its 2 592 bytes.
    ///
    /// # Errors
    /// [`CryptoCause`] for any other length.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, CryptoCause> {
        CryptoIdentityPqPublicKey::from_bytes(bytes)
            .map(Self)
            .map_err(CryptoCause)
    }

    /// The 2 592 bytes of the key.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8; IDENTITY_PQ_KEY_BYTES] {
        self.0.as_bytes()
    }

    /// The key as this crate holds it.
    pub(crate) const fn from_crypto(key: CryptoIdentityPqPublicKey) -> Self {
        Self(key)
    }

    /// The key as the lower crates hold it, borrowed.
    #[cfg(test)]
    pub(crate) const fn as_crypto(&self) -> &CryptoIdentityPqPublicKey {
        &self.0
    }
}

impl fmt::Debug for IdentityPqPublicKey {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Debug::fmt(&self.0, formatter)
    }
}

/// The 32 bytes that identify an account: a hash of both identity keys. Public
/// data.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct AccountId(CryptoAccountId);

impl AccountId {
    /// The id of the account whose identity keys are `identity` and
    /// `identity_pq`, both from one seed or one verified `IdentityDoc`.
    #[must_use]
    pub fn of(identity: &IdentityPublicKey, identity_pq: &IdentityPqPublicKey) -> Self {
        let pq_key_hash = IdentityPqKeyHash::of(&identity_pq.0);
        Self(CryptoAccountId::of(&identity.0, &pq_key_hash))
    }

    /// The 32 bytes of the id.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8; ACCOUNT_ID_BYTES] {
        self.0.as_bytes()
    }

    /// The id as this crate holds it.
    pub(crate) const fn from_crypto(id: CryptoAccountId) -> Self {
        Self(id)
    }

    /// The id as the lower crates hold it.
    #[cfg(test)]
    pub(crate) const fn to_crypto(self) -> CryptoAccountId {
        self.0
    }

    /// The id as the lower crates hold it, borrowed.
    pub(crate) const fn as_crypto(&self) -> &CryptoAccountId {
        &self.0
    }
}

impl fmt::Debug for AccountId {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Debug::fmt(&self.0, formatter)
    }
}

/// The public keys of an account as a verified record gave them, and its id. It
/// has no public constructor: only a verified `IdentityDoc` makes one.
#[derive(Clone, PartialEq, Eq)]
pub struct AccountKeys(CryptoAccountKeys);

impl AccountKeys {
    /// The account.
    #[must_use]
    pub fn account_id(&self) -> AccountId {
        AccountId(*self.0.account_id())
    }

    /// The classical identity public key of the account.
    #[must_use]
    pub fn identity_public_key(&self) -> IdentityPublicKey {
        IdentityPublicKey(*self.0.identity_public_key())
    }

    /// The ML-DSA-87 identity public key of the account.
    #[must_use]
    pub fn identity_pq_public_key(&self) -> IdentityPqPublicKey {
        IdentityPqPublicKey(self.0.identity_pq_public_key().clone())
    }

    /// The keys as this crate holds them.
    pub(crate) const fn from_crypto(keys: CryptoAccountKeys) -> Self {
        Self(keys)
    }

    /// The keys as the lower crates hold them, borrowed.
    pub(crate) const fn as_crypto(&self) -> &CryptoAccountKeys {
        &self.0
    }
}

impl fmt::Debug for AccountKeys {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Debug::fmt(&self.0, formatter)
    }
}

#[cfg(test)]
mod tests;
