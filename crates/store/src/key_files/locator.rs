// SPDX-License-Identifier: AGPL-3.0-only
//! The factor locator file (ADR 0008 section 2.10): `version 1 ‖ kind ‖ payload`,
//! at most [`LOCATOR_MAX_LEN`] bytes. Split from the parent module so each file
//! has one responsibility. A locator keeps the single-error classification of
//! ADR 0008 section 2.10: any unusable version is [`KeyFileError::LocatorUnusable`].

use crate::error::{KeyFileError, StoreError};

/// Format version of the locator file.
const FORMAT_VERSION: u8 = 1;
/// Largest locator file (ADR 0008 section 2.10).
pub const LOCATOR_MAX_LEN: usize = 4096;
/// The kinds that have a locator (ADR 0008 section 2.8: T0 and T1). For the
/// checks of [`Locator::new`] and the stray loop of an unlock; a removal loops
/// over the hardware kinds alone and lists the locator of kind `0x10` first
/// (card PS-963).
pub(super) const KINDS_WITH_A_LOCATOR: [u8; 5] = [0x01, 0x02, 0x03, 0x04, 0x10];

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
    /// payload that would pass the 4096-byte cap.
    pub fn new(kind: u8, payload: Vec<u8>) -> Result<Self, StoreError> {
        if !KINDS_WITH_A_LOCATOR.contains(&kind) || payload.len() + 2 > LOCATOR_MAX_LEN {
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
