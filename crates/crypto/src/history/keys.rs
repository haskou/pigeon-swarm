// SPDX-License-Identifier: AGPL-3.0-only
//! The two secret keys of the history format (ADR 0019 section 2.3).
//!
//! ```text
//! HistoryKey_k = HKDF-SHA256(salt = none, IKM = seed, info = root label of key version k, 32)
//! object_key   = HKDF-Expand(PRK = HistoryKey_k, info = "pigeon.history.object-key.v1" || 0x00 || header, 32)
//! ```
//!
//! [`HistoryKey`] is a root and never an AEAD key: its only use is as the PRK of
//! the object-key derivation. [`ObjectKey`] is derived from a [`HistoryHeader`]
//! and from nothing else, so no key can be made from unparsed or refused header
//! bytes (ADR 0019 section 2.7 step 9). Both are crate-private secret types:
//! zeroized on drop, with no `Debug`, `Display`, `Clone`, `Serialize` or bytes
//! getter (ADR 0001 section 2.7).

use sha2::Sha256;
use zeroize::ZeroizeOnDrop;

use super::HistoryHeader;
use super::error::HistoryError;
use crate::derive;
use crate::secret::Secret;
use crate::seed::SEED_LEN;
use pigeon_keys::aead::ObjectKey as AeadObjectKey;

/// `info` prefix of the per-object key (ADR 0019 section 2.3, registered in ADR
/// 0001 section 2.3 [A4] by amendment A16). The `0x00` after it ends the label.
const OBJECT_KEY_LABEL: &[u8] = b"pigeon.history.object-key.v1";
/// Length of both keys in bytes.
const KEY_LEN: usize = 32;

/// The root label of `key_version`, from the table of ADR 0019 section 2.3 rule 4.
/// A key version is mapped to a label by this table, never computed from the number.
fn root_label(key_version: u8) -> Result<&'static [u8], HistoryError> {
    match key_version {
        0 => Err(HistoryError::KeyVersionBelowFloor),
        1 => Ok(derive::HISTORY_LABEL),
        _ => Err(HistoryError::KeyVersionUnknown),
    }
}

/// The account's history root key for one key version (ADR 0019 section 2.3).
///
/// Re-derived from the seed on each use, never cached (ADR 0001 rule 3).
pub(crate) struct HistoryKey(Secret<[u8; KEY_LEN]>);

impl ZeroizeOnDrop for HistoryKey {}

impl HistoryKey {
    /// `HistoryKey_k` of the seed bytes, for the key version `key_version`.
    /// Called only by `Seed::history_key`, which owns the raw seed access.
    ///
    /// # Errors
    ///
    /// The key-version error for a version that has no root label, and
    /// [`HistoryError::Internal`] if HKDF refuses 32 bytes (unreachable).
    pub(crate) fn derive_from_seed(
        seed: &[u8; SEED_LEN],
        key_version: u8,
    ) -> Result<Self, HistoryError> {
        let label = root_label(key_version)?;
        #[cfg(test)]
        kdf_calls::record();
        let mut key = Self(Secret::zeroed());
        derive::expand_label(seed, label, key.0.fill_in_place())
            .map_err(|_| HistoryError::Internal)?;
        Ok(key)
    }
}

/// The key of one history object: AES-256-GCM key of every chunk of that object
/// (ADR 0019 sections 2.2 and 2.3), as the key adapter's purpose key, so it
/// seals and opens history objects only.
pub(super) struct ObjectKey(AeadObjectKey);

impl ZeroizeOnDrop for ObjectKey {}

impl ObjectKey {
    /// The object key of `header`: it binds the cipher id and the key version
    /// as well as the object id (ADR 0019 section 2.3 rule 2). This is the only
    /// production entry, and it takes the parsed header, never raw bytes.
    ///
    /// # Errors
    ///
    /// [`HistoryError::Internal`] if HKDF refuses 32 bytes (unreachable).
    pub(super) fn derive(
        history_key: &HistoryKey,
        header: &HistoryHeader,
    ) -> Result<Self, HistoryError> {
        Self::expand(history_key, &header.to_bytes())
    }

    /// The test-only bypass of ADR 0019 section 2.9 test 3: the key of 35
    /// arbitrary header bytes, so a flipped bit that the version checks would
    /// refuse can still be sent through the AEAD.
    #[cfg(test)]
    pub(super) fn derive_from_unchecked_bytes(
        history_key: &HistoryKey,
        header_bytes: &[u8; super::HEADER_LEN],
    ) -> Result<Self, HistoryError> {
        Self::expand(history_key, header_bytes)
    }

    /// The HKDF state over `HistoryKey_k`. A function of its own because a pinned
    /// suppression site must read the same in the test and the product build
    /// (`tools/guards/keylint`).
    #[expect(
        clippy::disallowed_types,
        reason = "the object key of ADR 0019 section 2.3 is derived here and nowhere else"
    )]
    fn expander(history_key: &HistoryKey) -> Result<hkdf::Hkdf<Sha256>, HistoryError> {
        hkdf::Hkdf::<Sha256>::from_prk(history_key.0.expose()).map_err(|_| HistoryError::Internal)
    }

    /// Expand-only HKDF with `HistoryKey_k` as the PRK (RFC 5869 section 3.3).
    fn expand(
        history_key: &HistoryKey,
        header_bytes: &[u8; super::HEADER_LEN],
    ) -> Result<Self, HistoryError> {
        #[cfg(test)]
        kdf_calls::record();
        let expander = Self::expander(history_key)?;
        let mut secret = Secret::zeroed();
        expander
            .expand_multi_info(
                &[OBJECT_KEY_LABEL, &[0x00], header_bytes],
                secret.fill_in_place(),
            )
            .map_err(|_| HistoryError::Internal)?;
        #[expect(
            clippy::disallowed_methods,
            reason = "the reviewed site of the AES-256-GCM object key constructor (spec §3.13.5 rule 12 (b)): the object key of one history object, from the HKDF of its header"
        )]
        let key = AeadObjectKey::new(secret);
        Ok(Self(key))
    }

    /// The adapter's key, for the AEAD of the chunks only.
    pub(super) const fn aead_key(&self) -> &AeadObjectKey {
        &self.0
    }
}

#[cfg(test)]
mod field_type_bindings {
    use super::*;

    // `ZeroizeOnDrop` above is a hand-written marker: it is true only while the
    // field wipes itself. These bindings stop compiling if a field stops being a
    // `Secret` or the adapter's key (both zeroize on drop).
    const _: fn(HistoryKey) -> Secret<[u8; KEY_LEN]> = |HistoryKey(secret)| secret;
    const _: fn(ObjectKey) -> AeadObjectKey = |ObjectKey(key)| key;
    const _: fn() = crate::test_support::assert_zeroize_on_drop::<AeadObjectKey>;
}

#[cfg(test)]
impl HistoryKey {
    /// Test access to the bytes, to compare against the vector file.
    pub(crate) fn bytes_for_test(&self) -> &[u8; KEY_LEN] {
        self.0.expose()
    }
}

#[cfg(test)]
impl ObjectKey {
    /// Test access to the bytes, to compare against the vector file.
    pub(super) fn bytes_for_test(&self) -> &[u8; KEY_LEN] {
        pigeon_keys::test_support::object_key_bytes(&self.0)
    }
}

/// A count of key derivations, so the tests can prove that none happens before
/// the header checks (ADR 0019 section 2.9 test 2: "a counter or a planted panic
/// in the KDF entry under `#[cfg(test)]`"). Per thread, so parallel tests do not
/// see each other's derivations.
#[cfg(test)]
pub(super) mod kdf_calls {
    use std::cell::Cell;

    thread_local! {
        static CALLS: Cell<u32> = const { Cell::new(0) };
    }

    /// Counts one derivation (a `HistoryKey` or an `ObjectKey`).
    pub(super) fn record() {
        CALLS.with(|calls| calls.set(calls.get() + 1));
    }

    /// The derivations made on this thread so far.
    pub(crate) fn count() -> u32 {
        CALLS.with(Cell::get)
    }
}
