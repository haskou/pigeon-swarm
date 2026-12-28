// SPDX-License-Identifier: AGPL-3.0-only
//! The factor locator file (ADR 0008 section 2.10): `version 1 ‖ kind ‖ payload`,
//! at most [`locator_max_len`] bytes. A locator keeps the single-error
//! classification of ADR 0008 section 2.10: any unusable version is
//! [`KeyFileError::LocatorUnusable`].

use pigeon_crypto::local_protection::factor_kind_has_locator;
use pigeon_platform::keystore::FactorKind;

use crate::error::{KeyFileError, StoreError};

/// Format version of the locator file.
const FORMAT_VERSION: u8 = 1;
/// The version and the kind, before the payload.
const HEADER_LEN: usize = 2;
/// Largest locator file of every kind but the hybrid one (ADR 0008 section 2.10).
pub const LOCATOR_MAX_LEN: usize = 4096;
/// Largest locator file of `macos-se-hybrid`: it holds an ML-KEM-1024
/// ciphertext and two key files (ADR 0008 section 2.10).
const HYBRID_LOCATOR_MAX_LEN: usize = 8192;

/// Largest locator file of `kind` (ADR 0008 section 2.10). Every read of a
/// locator file stops at this length and a longer payload is never written.
#[must_use]
pub const fn locator_max_len(kind: u8) -> usize {
    if kind == FactorKind::MacosSeHybrid.id() {
        HYBRID_LOCATOR_MAX_LEN
    } else {
        LOCATOR_MAX_LEN
    }
}

/// The kinds that have a locator (ADR 0008 section 2.8: T0 and T1), in
/// ascending order, read from the one kind table of `pigeon-crypto`
/// (`factor_kind_has_locator`). For the stray loop of an unlock; a removal
/// loops over the hardware kinds alone and lists the locator of kind `0x10`
/// first.
pub(super) fn kinds_with_a_locator() -> impl Iterator<Item = u8> {
    (u8::MIN..=u8::MAX).filter(|kind| factor_kind_has_locator(*kind))
}

/// A factor locator (ADR 0008 section 2.10): the kind and the platform's
/// bytes that find the hardware key or the credential-store item.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Locator {
    kind: u8,
    payload: Vec<u8>,
}

impl Locator {
    /// A locator of `kind` (T0 or T1) with the platform's `payload`.
    ///
    /// # Errors
    ///
    /// [`KeyFileError::LocatorUnusable`] for a kind without a locator or a
    /// payload that would pass the cap of the kind ([`locator_max_len`]).
    pub fn new(kind: u8, payload: Vec<u8>) -> Result<Self, StoreError> {
        if !factor_kind_has_locator(kind) || payload.len() + HEADER_LEN > locator_max_len(kind) {
            return Err(StoreError::KeyFile(KeyFileError::LocatorUnusable));
        }
        Ok(Self { kind, payload })
    }

    /// The factor kind id.
    #[must_use]
    pub const fn kind(&self) -> u8 {
        self.kind
    }

    /// The platform's bytes.
    #[must_use]
    pub fn payload(&self) -> &[u8] {
        &self.payload
    }

    pub(super) fn encode(&self) -> Vec<u8> {
        let mut bytes = vec![FORMAT_VERSION, self.kind];
        bytes.extend_from_slice(&self.payload);
        bytes
    }

    pub(super) fn decode(expected_kind: u8, bytes: &[u8]) -> Result<Self, StoreError> {
        match bytes {
            [FORMAT_VERSION, kind, payload @ ..] if *kind == expected_kind => {
                Self::new(*kind, payload.to_vec())
            }
            _ => Err(StoreError::KeyFile(KeyFileError::LocatorUnusable)),
        }
    }
}
